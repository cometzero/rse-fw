#!/usr/bin/env python3

#
# Copyright (c) 2026, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#

"""Capture an IRIS instruction trace and emit Cobertura XML."""

from __future__ import annotations

import argparse
import collections
import contextlib
import logging
import os
import queue
import re
import signal
import struct
import threading
import time
from pathlib import Path
from typing import Iterable

import iris.debug
import iris.error
from process_iris_trace import decode_trace_payload_native, generate_cobertura_from_pc_hits, rate

LOGGER = logging.getLogger("capture_iris_trace")

TRACE_DATA_FMT_V1_1 = "TRACE_DATA_FMT_V1_1"
DEBUG_LOG_NAME = "iris_trace_capture_debug.log"

SHUTDOWN_REQUESTED = threading.Event()
SHUTDOWN_IDLE_SECONDS = 0.5


def parse_args() -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    source_dir = Path(os.environ.get("SOURCE_DIR", script_dir.parent.parent)).resolve()
    default_build_dir = Path(os.environ.get("BUILD_DIR", source_dir / "build")).resolve()
    parser = argparse.ArgumentParser(
        description="Capture IRIS execution trace and emit Cobertura XML."
    )
    parser.add_argument("--host", default="127.0.0.1",
                        help="IRIS host to connect to.")
    parser.add_argument("--port", type=int, required=True,
                        help="IRIS port to connect to.")
    parser.add_argument(
        "--coverage-xml",
        default=os.environ.get("CODE_COVERAGE_XML_FILE"),
        help="Cobertura XML output file written directly by the capture process.",
    )
    parser.add_argument(
        "--source-dir",
        default=str(source_dir),
        help="Repository root used for relative source paths.",
    )
    parser.add_argument(
        "--build-dir",
        default=str(default_build_dir),
        help="Build directory containing bin/*.elf.",
    )
    parser.add_argument(
        "--elf-filter",
        default=os.environ.get("ELF_FILTER", "bl1_main,bl1_loader"),
        help="Comma-separated ELF basenames or paths.",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        help="Exact IRIS instance name to trace. May be passed multiple times.",
    )
    parser.add_argument(
        "--target-prefix",
        action="append",
        default=[],
        help=(
            "IRIS instance suffix to trace, resolved by appending '.cpu'. "
            "May be passed multiple times."
        ),
    )
    parser.add_argument("--target-regex", default="",
                        help="Regular expression used to select targets by IRIS instance name.")
    parser.add_argument("--buffer-size", type=int, default=1024 * 1024,
                        help="TRACE_DATA_FMT_V1_1 callback buffer size in bytes.")
    parser.add_argument("--stream-parse-queue-size", type=int, default=1024,
                        help="Maximum number of TRACE_DATA callbacks to queue for live parsing.")
    parser.add_argument("--stream-parse-warn-threshold", type=int, default=16,
                        help="Warn when the live parser backlog reaches this many callbacks.")
    parser.add_argument("--connect-timeout", type=float, default=30.0,
                        help="Seconds to wait for the IRIS server to become available.")
    parser.add_argument("--poll-interval", type=float, default=0.1,
                        help="Polling interval while waiting for shutdown.")
    parser.add_argument("--stop-timeout", type=float, default=15.0,
                        help="Seconds to wait for outstanding trace data to drain during shutdown.")
    parser.add_argument(
        "--release-model",
        default=("IRIS_START_PAUSED" not in os.environ),
        action="store_true",
        help="Release a paused model after trace attachment is active.",
    )
    parser.add_argument(
        "--keep-paused",
        dest="release_model",
        action="store_false",
        help="Leave the model paused after trace attachment.",
    )
    parser.add_argument(
        "--pc-remap",
        action="append",
        default=[],
        metavar="SRC:DST:SIZE",
        help="Ignored for raw trace capture. Kept for compatibility.",
    )
    parser.add_argument(
        "--ready-file",
        help="File to create once trace capture is attached and ready.",
    )
    parser.add_argument("--verbose", "-v", action="count", default=0,
                        help="Increase logging verbosity.")
    args = parser.parse_args()

    if not args.coverage_xml:
        parser.error("--coverage-xml is required")

    return args


def debug_log_path(args: argparse.Namespace) -> Path:
    if args.coverage_xml:
        return Path(args.coverage_xml).resolve().parent / DEBUG_LOG_NAME
    return Path.cwd() / DEBUG_LOG_NAME


def configure_logging(verbose: int, args: argparse.Namespace) -> Path:
    level = logging.WARNING
    if verbose == 1:
        level = logging.INFO
    elif verbose >= 2:
        level = logging.DEBUG

    log_path = debug_log_path(args)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.setLevel(logging.DEBUG)

    stream_handler = logging.StreamHandler()
    stream_handler.setLevel(level)
    stream_handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    root_logger.addHandler(stream_handler)

    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    root_logger.addHandler(file_handler)

    return log_path


def resolve_coverage_xml_output_path(requested_path: Path) -> Path:
    output_path = requested_path.resolve()
    if not output_path.exists():
        return output_path

    suffix_index = 1
    while True:
        candidate = output_path.with_name(
            f"{output_path.stem}_{suffix_index}{output_path.suffix}"
        )
        if not candidate.exists():
            LOGGER.warning(
                "Coverage XML %s already exists; writing trace output to %s",
                output_path,
                candidate,
            )
            return candidate
        suffix_index += 1


def wait_for_model(host: str, port: int, timeout: float) -> iris.debug.NetworkModel:
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            return iris.debug.NetworkModel(host, port, timeoutInMs=5000,
                                           client_name="client.iris_covtrace")
        except (TypeError, iris.error.IrisError) as exc:
            last_error = exc
            LOGGER.debug("IRIS connect attempt to %s:%d failed: %s", host, port, exc)
            time.sleep(0.2)
    raise SystemExit(
        f"Could not connect to IRIS server at {host}:{port} within {timeout:.1f}s: {last_error}"
    )


def is_rse_target(target_name: str) -> bool:
    return bool(re.search(r"(^|[.])(rse|rseil)([.]|$)", target_name))


def select_targets(model: iris.debug.NetworkModel, args: argparse.Namespace):
    cpus = list(model.get_cpus())
    if not cpus:
        raise SystemExit("No CPU targets found in the IRIS model")

    cpus_by_name = {cpu.instName: cpu for cpu in cpus}

    if args.target:
        selected = []
        seen_target_names: set[str] = set()
        for requested in args.target:
            for target_name in (item.strip() for item in requested.split(",") if item.strip()):
                if target_name in seen_target_names:
                    continue
                seen_target_names.add(target_name)
                target = cpus_by_name.get(target_name)
                if target is None:
                    LOGGER.warning(
                        "Requested IRIS target %s was not found in the model; ignoring it",
                        target_name,
                    )
                    continue
                selected.append(target)
        if not selected:
            raise SystemExit("No CPU targets matched the requested selection")
        return selected

    if args.target_prefix:
        selected = []
        seen_target_names: set[str] = set()
        for requested in args.target_prefix:
            for target_prefix in (item.strip() for item in requested.split(",") if item.strip()):
                target_name = (
                    target_prefix if target_prefix.endswith(".cpu") else f"{target_prefix}.cpu"
                )
                if target_name in seen_target_names:
                    continue
                seen_target_names.add(target_name)

                target = cpus_by_name.get(target_name)
                if target is None:
                    suffix = f".{target_name}"
                    target = next(
                        (cpu for cpu in cpus if cpu.instName.endswith(suffix)),
                        None,
                    )
                if target is None:
                    LOGGER.warning(
                        "Requested IRIS target prefix %s did not match any CPU; ignoring it",
                        target_prefix,
                    )
                    continue
                selected.append(target)
        if not selected:
            raise SystemExit("No CPU targets matched the requested selection")
        return selected

    selected = cpus
    if args.target_regex:
        pattern = re.compile(args.target_regex)
        selected = [cpu for cpu in cpus if pattern.search(cpu.instName)]
    else:
        rse_cpus = [cpu for cpu in cpus if is_rse_target(cpu.instName)]
        if rse_cpus:
            selected = rse_cpus

    if not selected:
        raise SystemExit("No CPU targets matched the requested selection")

    return selected


def coerce_trace_data(data_field, size: int) -> bytes:
    if isinstance(data_field, bytes):
        return data_field[:size]

    if isinstance(data_field, bytearray):
        return bytes(data_field[:size])

    if isinstance(data_field, (list, tuple)):
        try:
            return bytes(data_field)[:size]
        except ValueError:
            packed = bytearray()
            extend = packed.extend
            for value in data_field:
                extend(struct.pack("<Q", int(value)))
            return bytes(packed[:size])

    if isinstance(data_field, Iterable):
        try:
            return bytes(data_field)[:size]
        except (TypeError, ValueError):
            packed = bytearray()
            extend = packed.extend
            for value in data_field:
                extend(struct.pack("<Q", int(value)))
            return bytes(packed[:size])

    raise TypeError(f"Unsupported DATA field type: {type(data_field)!r}")


class LiveTraceParser:
    _STOP = object()

    def __init__(self, target_name: str, max_queue_size: int, warn_threshold: int):
        self.target_name = target_name
        self._queue: queue.Queue[object] = queue.Queue(maxsize=max_queue_size)
        self._warn_threshold = max(1, min(warn_threshold, max_queue_size))
        self._thread = threading.Thread(
            target=self._run,
            name=f"iris-live-parse-{re.sub(r'[^A-Za-z0-9_.-]+', '_', target_name)}",
            daemon=True,
        )
        self._exception: Exception | None = None
        self._last_pc: int | None = None
        self._last_iset: int | None = None
        self.pc_hits: collections.Counter[int] = collections.Counter()
        self.callbacks_processed = 0
        self.instructions_processed = 0
        self.callbacks_dropped = 0
        self._warned_backlog = 0
        self._warned_drop_count = 0

    def start(self) -> None:
        self._thread.start()

    def enqueue(self, data: bytes, callback_index: int) -> None:
        try:
            self._queue.put_nowait((callback_index, data))
        except queue.Full:
            self.callbacks_dropped += 1
            if (
                self._warned_drop_count == 0
                or self.callbacks_dropped >= self._warned_drop_count + 10
            ):
                LOGGER.warning(
                    "Live trace parser on %s is not keeping up; dropped %d callback(s)",
                    self.target_name,
                    self.callbacks_dropped,
                )
                self._warned_drop_count = self.callbacks_dropped
            return

        backlog = self._queue.qsize()
        if backlog >= self._warn_threshold and backlog > self._warned_backlog:
            LOGGER.warning(
                "Live trace parser backlog on %s reached %d callback(s)",
                self.target_name,
                backlog,
            )
            self._warned_backlog = backlog

    def finish(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout

        while self._thread.is_alive():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(
                    f"Timed out signalling live trace parser shutdown on {self.target_name}"
                )
            try:
                self._queue.put(self._STOP, timeout=min(0.1, remaining))
                break
            except queue.Full:
                continue

        remaining = max(0.0, deadline - time.monotonic())
        self._thread.join(timeout=remaining)
        if self._thread.is_alive():
            raise RuntimeError(
                f"Timed out waiting for live trace parser shutdown on {self.target_name}"
            )
        if self._exception is not None:
            raise RuntimeError(
                f"Live trace parser failed on {self.target_name}: {self._exception}"
            ) from self._exception
        if self.callbacks_dropped:
            LOGGER.warning(
                "Live trace parser on %s dropped %d callback(s)",
                self.target_name,
                self.callbacks_dropped,
            )
        LOGGER.info(
            "Live trace parser processed %d callback(s), %d instruction record(s) on %s",
            self.callbacks_processed,
            self.instructions_processed,
            self.target_name,
        )

    def wait_until_drained(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._queue.unfinished_tasks == 0:
                return True
            time.sleep(0.05)
        return self._queue.unfinished_tasks == 0

    def _run(self) -> None:
        try:
            while True:
                item = self._queue.get()
                try:
                    if item is self._STOP:
                        return
                    callback_index, data = item
                    self._decode_payload(data, int(callback_index))
                finally:
                    self._queue.task_done()
        except Exception as exc:
            self._exception = exc
            LOGGER.exception("Live trace parser failed on %s", self.target_name)
            SHUTDOWN_REQUESTED.set()

    def _decode_payload(self, payload: bytes, callback_index: int) -> None:
        self.callbacks_processed += 1
        pc_hits = self.pc_hits
        instructions_processed = self.instructions_processed
        last_pc = self._last_pc
        last_iset = self._last_iset

        native = decode_trace_payload_native(
            payload,
            last_pc,
            last_iset,
            context_label=f"at callback {callback_index}",
        )
        last_pc, last_iset, hits, decoded_instructions = native
        pc_hits.update(hits)

        self._last_pc = last_pc
        self._last_iset = last_iset
        self.instructions_processed = instructions_processed + decoded_instructions


class IrisTraceSession:
    def __init__(self, model: iris.debug.NetworkModel, target, args: argparse.Namespace):
        self.model = model
        self.target = target
        self.args = args
        self.stream_id = None
        self.callback_name = None
        self._callback_count = 0
        self._last_callback_time = 0.0
        self.live_parser: LiveTraceParser | None = None
        self.pc_hits: collections.Counter[int] = collections.Counter()

    def enable(self) -> None:
        self.live_parser = LiveTraceParser(
            self.target.instName,
            max_queue_size=self.args.stream_parse_queue_size,
            warn_threshold=self.args.stream_parse_warn_threshold,
        )
        self.live_parser.start()
        LOGGER.info("Started live trace parser on %s", self.target.instName)
        try:
            self._enable_trace_data()
        except Exception as exc:
            raise SystemExit(
                f"Failed to enable {TRACE_DATA_FMT_V1_1} on {self.target.instName}: {exc}"
            ) from exc

    def close(self) -> None:
        if self.stream_id is not None:
            LOGGER.info("Destroying event stream %s on %s", self.stream_id, self.target.instName)
            with contextlib.suppress(Exception):
                self.model.client.irisCall().eventStream_destroy(
                    instId=self.target.instId,
                    esId=self.stream_id,
                )
            self.stream_id = None

    def wait_for_shutdown_drain(self, timeout: float, idle_period: float) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            idle_for = self.idle_for()
            parser_drained = True
            if self.live_parser is not None:
                parser_drained = self.live_parser.wait_until_drained(0.1)
            if idle_for >= idle_period and parser_drained:
                LOGGER.info("Observed quiescent trace stream on %s", self.target.instName)
                return
            time.sleep(0.05)
        raise TimeoutError(f"Timed out waiting for shutdown drain on {self.target.instName}")

    def idle_for(self) -> float:
        if self._last_callback_time == 0.0:
            return float("inf")
        return time.monotonic() - self._last_callback_time

    @property
    def callback_count(self) -> int:
        return self._callback_count

    def _enable_trace_data(self) -> None:
        self.callback_name = f"ec_trace_data_{self.target.instId}"
        self.model.client.instance.registerEventCallback(
            self.callback_name,
            self._ec_trace_data,
            "TRACE_DATA_FMT_V1_1 coverage callback",
        )

        event_source = self.model.client.irisCall().event_getEventSource(
            instId=self.target.instId,
            name=TRACE_DATA_FMT_V1_1,
        )

        create_args = {
            "instId": self.target.instId,
            "evSrcId": event_source.evSrcId,
            "ecInstId": self.model.client.instId,
            "ecFunc": self.callback_name,
            "options": {
                "selfContained": True,
                "bufferSize": self.args.buffer_size,
            },
        }

        try:
            self.stream_id = self.model.client.irisCall().eventStream_create(**create_args)
        except TypeError:
            create_args.pop("options")
            self.stream_id = self.model.client.irisCall().eventStream_create(**create_args)
            self.model.client.irisCall().eventStream_setOptions(
                instId=self.target.instId,
                esId=self.stream_id,
                options={
                    "selfContained": True,
                    "bufferSize": self.args.buffer_size,
                },
            )

        LOGGER.info(
            "Enabled %s on %s with stream id %s and buffer size %d",
            TRACE_DATA_FMT_V1_1,
            self.target.instName,
            self.stream_id,
            self.args.buffer_size,
        )

    def _ec_trace_data(self, esId=None, fields=None, time_value=None,
                       sInstId=None, syncEc=False, **kwargs):
        try:
            del esId, time_value, sInstId, syncEc, kwargs
            if SHUTDOWN_REQUESTED.is_set():
                LOGGER.info(
                    "Ignoring TRACE_DATA callback on %s after shutdown request",
                    self.target.instName,
                )
                return
            if fields is None:
                raise ValueError("TRACE_DATA_FMT_V1_1 callback did not provide fields")
            self._callback_count += 1
            self._last_callback_time = time.monotonic()
            data = coerce_trace_data(fields["DATA"], int(fields["SIZE"]))
            LOGGER.info(
                "TRACE_DATA callback %d on %s: %d bytes",
                self._callback_count,
                self.target.instName,
                len(data),
            )
            if self.live_parser is not None:
                self.live_parser.enqueue(data, self._callback_count)
        except Exception:
            LOGGER.exception("TRACE_DATA callback failed on %s", self.target.instName)
            raise


def session_state_summary(sessions: list[IrisTraceSession]) -> str:
    parts = []
    for session in sessions:
        parts.append(
            f"{session.target.instName}:callbacks={session.callback_count},"
            f"idle_for={session.idle_for():.3f}s"
        )
    return "; ".join(parts) if parts else "<no sessions>"


def wait_for_shutdown_request(
    poll_interval: float,
    sessions: list[IrisTraceSession],
) -> None:
    last_state_log = 0.0
    while not SHUTDOWN_REQUESTED.is_set():
        now = time.monotonic()
        if now - last_state_log >= 5.0:
            LOGGER.info(
                "Waiting for shutdown request; %s",
                session_state_summary(sessions),
            )
            last_state_log = now
        time.sleep(poll_interval)


def request_shutdown(signum, _frame) -> None:
    LOGGER.warning(
        "Received signal %s; finalizing trace before exit; %s",
        signum,
        "shutdown requested",
    )
    SHUTDOWN_REQUESTED.set()


def install_signal_handlers() -> None:
    signal.signal(signal.SIGTERM, request_shutdown)
    signal.signal(signal.SIGINT, request_shutdown)


def combine_pc_hits(sessions: list[IrisTraceSession]) -> collections.Counter[int]:
    combined: collections.Counter[int] = collections.Counter()
    for session in sessions:
        combined.update(session.pc_hits)
        if session.live_parser is not None:
            combined.update(session.live_parser.pc_hits)
    return combined


def signal_ready(ready_file: str | None) -> None:
    if ready_file is None:
        return

    ready_path = Path(ready_file)
    ready_path.parent.mkdir(parents=True, exist_ok=True)
    ready_path.write_text("ready\n", encoding="utf-8")


def main() -> int:
    args = parse_args()
    log_path = configure_logging(args.verbose, args)
    install_signal_handlers()
    LOGGER.info("Detailed debug log path: %s", log_path)
    print(f"Detailed debug log: {log_path}", flush=True)
    output_path = resolve_coverage_xml_output_path(Path(args.coverage_xml))

    model = wait_for_model(args.host, args.port, args.connect_timeout)
    try:
        targets = select_targets(model, args)
        LOGGER.info(
            "Tracing %d target(s): %s",
            len(targets),
            ", ".join(target.instName for target in targets),
        )

        sessions = [IrisTraceSession(model, target, args) for target in targets]
        try:
            for session in sessions:
                session.enable()

            if args.release_model:
                LOGGER.info("Model paused; releasing execution")
                model.run(blocking=False)
            else:
                LOGGER.info("Waiting for an external controller to start execution")

            signal_ready(args.ready_file)

            wait_for_shutdown_request(args.poll_interval, sessions)

            for session in sessions:
                if SHUTDOWN_REQUESTED.is_set():
                    try:
                        session.wait_for_shutdown_drain(
                            args.stop_timeout,
                            SHUTDOWN_IDLE_SECONDS,
                        )
                    except TimeoutError as exc:
                        LOGGER.warning("%s", exc)

            for session in sessions:
                if session.live_parser is not None:
                    LOGGER.info(
                        "Finishing live parser on %s after %d callback(s)",
                        session.target.instName,
                        session.callback_count,
                    )
                    session.live_parser.finish(args.stop_timeout)

            for session in reversed(sessions):
                session.close()

            if args.coverage_xml:
                covered, valid, elf_trace_hits = generate_cobertura_from_pc_hits(
                    Path(args.source_dir).resolve(),
                    Path(args.build_dir).resolve(),
                    output_path,
                    combine_pc_hits(sessions),
                    elf_filter=args.elf_filter,
                )
                for elf_name in sorted(elf_trace_hits):
                    print(
                        f"Mapped {len(elf_trace_hits[elf_name])} traced PCs into {elf_name}",
                        flush=True,
                    )
                percent = 100.0 * rate(covered, valid)
                print(f"lines......: {percent:.2f}% ({covered}/{valid})", flush=True)
                print(f"Wrote {output_path}", flush=True)

        finally:
            for session in reversed(sessions):
                session.close()
    finally:
        LOGGER.info("Releasing IRIS model connection")
        model.release(shutdown=False)

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception:
        LOGGER.exception("Unhandled capture_iris_trace failure")
        raise
