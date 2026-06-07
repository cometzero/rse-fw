#!/usr/bin/env python3

# -----------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -----------------------------------------------------------------------------

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import timedelta
import json
import logging
from pathlib import Path
import sys

import test_framework.framework as framework
import test_framework.helpers.execution as execution_helpers
from test_framework.helpers import ansi_colors
from test_framework.helpers.output_helpers import test_failed, test_passed

try:
    import cavp_bridge
except ImportError:
    import tests.cavp.cavp_bridge as cavp_bridge


logger = logging.getLogger(Path(__file__).stem)

DEFAULT_VECTOR_DIR = Path(__file__).resolve().parent / "vectors"
DEFAULT_CASE_TIMEOUT_SECONDS = cavp_bridge.DEFAULT_CASE_TIMEOUT_SECONDS
DEFAULT_POLL_INTERVAL_SECONDS = cavp_bridge.DEFAULT_POLL_INTERVAL_SECONDS
SUITE_SETUP_TIMEOUT_SECONDS = 120

_cavp_bridge: cavp_bridge.CAVPBridge | None = None


@dataclass(frozen=True)
class CAVPTestVector:
    name: str
    algorithm: str
    input: str
    expected_output: str


@dataclass
class CAVPTestState(framework.TestState):
    algorithm: str
    test_vectors: list[CAVPTestVector]


class CAVPTestError(RuntimeError):
    pass


def _load_cavp_vector_file(
    vector_file: Path,
    algorithm_filter: set[str] | None,
) -> list[CAVPTestVector]:
    with vector_file.open("r", encoding="utf-8") as json_file:
        manifest = json.load(json_file)

    raw_vectors = manifest.get("vectors")
    if not isinstance(raw_vectors, list):
        raise CAVPTestError(f"{vector_file} does not contain a vectors list")

    vectors = []
    for idx, raw_vector in enumerate(raw_vectors, start=1):
        if not isinstance(raw_vector, dict):
            raise CAVPTestError(f"{vector_file} vector {idx} is not an object")

        algorithm = raw_vector.get("algorithm", "")
        if algorithm_filter and algorithm not in algorithm_filter:
            continue

        try:
            vectors.append(CAVPTestVector(
                name=str(raw_vector["name"]),
                algorithm=str(algorithm),
                input=str(raw_vector["input"]),
                expected_output=str(raw_vector["expected_output"]),
            ))
        except KeyError as exc:
            raise CAVPTestError(
                f"{vector_file} vector {idx} is missing {exc.args[0]}"
            ) from exc

    return vectors


def _vector_files(vector_path: Path) -> list[Path]:
    if vector_path.is_file():
        return [vector_path]
    if not vector_path.is_dir():
        raise CAVPTestError(f"{vector_path} is not a vector file or directory")

    vector_files = sorted(
        path for path in vector_path.iterdir()
        if path.is_file() and path.suffix == ".json"
    )
    if not vector_files:
        raise CAVPTestError(f"{vector_path} does not contain JSON vectors")

    return vector_files


def _load_cavp_vectors(vector_path: Path,
                       algorithm_filter: set[str] | None) -> list[CAVPTestVector]:
    vectors = []

    for vector_file in _vector_files(vector_path):
        vectors.extend(_load_cavp_vector_file(
            vector_file,
            algorithm_filter,
        ))

    if not vectors:
        raise CAVPTestError(f"No CAVP vectors selected from {vector_path}")

    return vectors


def _check_cavp_response(response: dict, case_id: int,
                         test_vector: CAVPTestVector):
    if "error" in response:
        raise CAVPTestError(
            f"CAVP {test_vector.name} vector {case_id} failed: "
            f"{response['error']}"
        )

    output = response.get("output")
    if not isinstance(output, str):
        raise CAVPTestError(
            f"CAVP {test_vector.name} vector {case_id} returned no output: "
            f"{json.dumps(response)}"
        )

    expected_output = test_vector.expected_output
    if output != expected_output:
        raise CAVPTestError(
            f"CAVP {test_vector.name} vector {case_id} output mismatch\n"
            f"returned: {output}\n"
            f"expected: {expected_output}"
        )


def _setup_cavp_bridge() -> cavp_bridge.CAVPBridge:
    symbol_axf_file = cavp_bridge.default_symbol_axf_file(
        cavp_bridge.DEFAULT_AXF_NAME)

    cavp_bridge.configure_cavp_axf_path(
        cavp_bridge.DEFAULT_AXF_NAME,
        str(Path(symbol_axf_file).resolve()),
    )

    shared_memory = cavp_bridge.resolve_shared_memory(
        cavp_bridge.DEFAULT_AXF_NAME,
        cavp_bridge.DEFAULT_CONTROL_SYMBOL,
        cavp_bridge.DEFAULT_INPUT_SYMBOL,
        cavp_bridge.DEFAULT_OUTPUT_SYMBOL,
        cavp_bridge.DEFAULT_BUFFER_SIZE,
        cavp_bridge.DEFAULT_BUFFER_SIZE,
    )
    return cavp_bridge.CAVPBridge(
        framework.get_probe(),
        shared_memory,
        DEFAULT_CASE_TIMEOUT_SECONDS,
        DEFAULT_POLL_INTERVAL_SECONDS,
    )


def setup_cavp_suite(_execution_context):
    global _cavp_bridge

    _cavp_bridge = _setup_cavp_bridge()
    execution_helpers.resume_execution()
    _cavp_bridge._wait_for_target_idle()
    return test_passed()


def is_cavp_lcs_state(lcs_state: framework.LCSState) -> bool:
    return (
        lcs_state.lcs == framework.LCS.LCM_LCS_CM
        and lcs_state.tp_mode == framework.TP_MODE.LCM_TP_MODE_VIRGIN
    )


def _load_vectors_for_algorithm(algorithm: str) -> list[CAVPTestVector]:
    return _load_cavp_vectors(
        DEFAULT_VECTOR_DIR,
        {algorithm},
    )


def setup_cavp_test(algorithm: str):
    def setup(state: framework.BeforeState):
        return state, CAVPTestState.from_before_state(
            state,
            algorithm=algorithm,
            test_vectors=_load_vectors_for_algorithm(algorithm),
        )

    return setup


def cavp_test_timeout(algorithm: str):
    def timeout():
        return timedelta(
            seconds=(len(_load_vectors_for_algorithm(algorithm)) *
                     DEFAULT_CASE_TIMEOUT_SECONDS) + 30,
        )

    return timeout


def test_cavp_algorithm(test_state: CAVPTestState):
    if _cavp_bridge is None:
        return test_failed("CAVP bridge was not configured")

    total_cases = len(test_state.test_vectors)
    failed_cases = []
    logger.info(
        "CAVP %s started: running %u vectors",
        test_state.algorithm,
        total_cases,
    )

    for case_id, test_vector in enumerate(test_state.test_vectors, start=1):
        logger.debug(
            "Running CAVP %s vector %u/%u",
            test_vector.name,
            case_id,
            total_cases,
        )
        try:
            response = cavp_bridge.response_to_json(
                _cavp_bridge.execute_case(cavp_bridge.CAVPRequest(
                    payload=bytes.fromhex(test_vector.input),
                ))
            )
            _check_cavp_response(response, case_id, test_vector)
        except CAVPTestError as exc:
            logger.error("%s", ansi_colors.red(str(exc)))
            failed_cases.append(f"{case_id}: {test_vector.name}")
        except ValueError as exc:
            error_message = (
                f"CAVP {test_vector.name} vector {case_id} has invalid input: "
                f"{exc}"
            )
            logger.error("%s", ansi_colors.red(error_message))
            failed_cases.append(f"{case_id}: {test_vector.name}")

    passed_cases = total_cases - len(failed_cases)
    if failed_cases:
        logger.info(
            "CAVP %s completed: %u/%u vectors passed",
            test_state.algorithm,
            passed_cases,
            total_cases,
        )
        return test_failed(
            f"CAVP {test_state.algorithm} failed: "
            f"{passed_cases}/{total_cases} vectors passed; "
            f"failed vectors: {', '.join(failed_cases)}"
        )

    logger.info(
        "CAVP %s completed: %u vectors passed",
        test_state.algorithm,
        total_cases,
    )
    return test_passed()


CAVP_TESTS = [
    framework.Test(
        id="RSE_TEST_CAVP_SHA2_256",
        name="CAVP SHA2-256 vectors",
        enablement_flags=["TEST_BL1_MAIN_CAVP"],
        is_lcs_state_valid=is_cavp_lcs_state,
        state_setup=setup_cavp_test("SHA2-256"),
        companion_function=test_cavp_algorithm,
        validate_final_state=None,
        reset_on_success=False,
        reset_on_failure=False,
        timeout=cavp_test_timeout("SHA2-256"),
    ),
    framework.Test(
        id="RSE_TEST_CAVP_AES_CCM",
        name="CAVP AES-CCM vectors",
        enablement_flags=["TEST_BL1_MAIN_CAVP"],
        is_lcs_state_valid=is_cavp_lcs_state,
        state_setup=setup_cavp_test("AES-CCM"),
        companion_function=test_cavp_algorithm,
        validate_final_state=None,
        reset_on_success=False,
        reset_on_failure=False,
        timeout=cavp_test_timeout("AES-CCM"),
    ),
]


CAVP_SUITES = [
    framework.TestSuite(
        name="CAVP",
        suite_execution_setup=setup_cavp_suite,
        suite_execution_setup_timeout=timedelta(seconds=SUITE_SETUP_TIMEOUT_SECONDS),
        tests=CAVP_TESTS,
    ),
]


def get_suites(test_names: list[str] | None = None):
    available_tests = {test.id for test in CAVP_TESTS}

    if not test_names:
        return [
            replace(test_suite, tests=list(test_suite.tests))
            for test_suite in CAVP_SUITES
        ]

    unknown_tests = set(test_names) - available_tests
    if unknown_tests:
        raise ValueError(f"Unknown CAVP tests: {', '.join(sorted(unknown_tests))}")

    return [
        replace(
            test_suite,
            tests=[test for test in test_suite.tests if test.id in test_names],
        )
        for test_suite in CAVP_SUITES
        if any(test.id in test_names for test in test_suite.tests)
    ]


def add_tests_to_suite():
    for test_suite in get_suites():
        framework.add_test_suite(test_suite)


if __name__ == "__main__":
    add_tests_to_suite()
    sys.exit(framework.main(
        True,
        skip_provisioning=True,
    ))
