#!/usr/bin/env python3

# -------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
# -------------------------------------------------------------------------------

import test_framework.probe as probe_module
import argparse
import importlib
import logging
import os
import sys
import time

from enum import Enum

PYTHON_FRAMEWORK_DIR = os.path.realpath(
    os.path.join(os.path.dirname(__file__), "..", "python_framework")
)
sys.path.append(PYTHON_FRAMEWORK_DIR)


logger = logging.getLogger("DCSU")


def _chunk_bytes(value: bytes, chunk_size: int):
    return [value[i:i + chunk_size] for i in range(0, len(value), chunk_size)]


def _value_fits_in_bits(value: int, bits: int):
    return value <= ((1 << bits) - 1)


def _write_register(probe, register: str, value: int):
    probe.write_register(component="dcsu", register=register, value=value)


def _read_register(probe, register: str) -> int:
    return probe.read_register(component="dcsu", register=register)


def _get_probe():
    return probe_module.get_probe()


def _normalize_data(data: bytes) -> bytes:
    data_bytes = data
    padding = 4 - len(data_bytes) % 4
    if padding != 4:
        data_bytes += b"\0" * padding

    return data_bytes


def _checksum_data(data: bytes, extra_words: list[int] | None = None) -> int:
    checksum = sum(data)

    if extra_words is not None:
        for word in extra_words:
            checksum += sum(word.to_bytes(4, "little"))

    return checksum % ((1 << 14) - 1)


def _read_import_data(data: bytes | None = None, data_file: str | None = None) -> bytes:
    assert (data is None) != (
        data_file is None), "Exactly one of data or data_file must be set"

    if data_file is not None:
        with open(data_file, "rb") as f:
            return _normalize_data(f.read())

    return _normalize_data(data)


class dcsu_tx_command(Enum):
    DCSU_TX_COMMAND_GENERATE_SOC_UNIQUE_ID = 0x1
    DCSU_TX_COMMAND_WRITE_SOC_FAMILY_ID = 0x2
    DCSU_TX_COMMAND_WRITE_SOC_IEEE_ECID = 0x3
    DCSU_TX_COMMAND_COMPUTE_ZC_SOC_IDS = 0x4
    DCSU_TX_COMMAND_READ_SOC_FAMILY_ID = 0x5
    DCSU_TX_COMMAND_READ_SOC_IEEE_ECID = 0x6
    DCSU_TX_COMMAND_WRITE_SOC_CONFIG_DATA = 0x7
    DCSU_TX_COMMAND_COMPUTE_ZC_SOC_CFG = 0x8
    DCSU_TX_COMMAND_READ_SOC_CONFIG_DATA = 0x9
    DCSU_TX_COMMAND_IMPORT_DATA_NO_CHECKSUM = 0xA
    DCSU_TX_COMMAND_IMPORT_DATA_CHECKSUM = 0xB
    DCSU_TX_COMMAND_COMPLETE_IMPORT_DATA = 0xC
    DCSU_TX_COMMAND_CANCEL_IMPORT_DATA_WITH_CHECKSUM = 0xD
    DCSU_TX_COMMAND_READ_COD_DATA = 0xE
    DCSU_TX_COMMAND_READ_EC_PARAMS = 0xF
    DCSU_TX_COMMAND_SET_SE_DEV = 0x10
    DCSU_TX_COMMAND_SET_PS_FC = 0x11
    DCSU_TX_COMMAND_SET_FEATURE_CTRL = 0x12


class dcsu_rx_command(Enum):
    DCSU_RX_COMMAND_IMPORT_READY = 0x1
    DCSU_RX_COMMAND_REPORT_STATUS = 0x2
    DCSU_RX_COMMAND_EXPORT_DATA_WITH_CHECKSUM = 0x3
    DCSU_RX_COMMAND_EXPORT_DATA_NO_CHECKSUM = 0x4
    DCSU_RX_COMMAND_COMPLETE_EXPORT_DATA = 0x5


class dcsu_tx_message_error(Enum):
    DCSU_TX_MSG_RESP_NO_RESP = 0x0
    DCSU_TX_MSG_RESP_SUCCESS = 0x1
    DCSU_TX_MSG_RESP_OTP_ALREADY_WRITTEN = 0x2
    DCSU_TX_MSG_RESP_OTP_WRITE_FAILED = 0x3
    DCSU_TX_MSG_RESP_TOO_LARGE_OFFSET_PARAM = 0x4
    DCSU_TX_MSG_RESP_TOO_LARGE_ACCESS_REQUEST = 0x5
    DCSU_TX_MSG_RESP_BAD_INTEGRITY_VALUE = 0x6
    DCSU_TX_MSG_RESP_SOC_FAM_ID_NOT_INIT = 0x7
    DCSU_TX_MSG_RESP_SOC_IEEE_ECID_NOT_INIT = 0x8
    DCSU_TX_MSG_RESP_GENERATE_SOC_UNIQUE_ID_NI = 0x9
    DCSU_TX_MSG_RESP_VERIFY_BLOB_FAILED = 0xA
    DCSU_TX_MSG_RESP_UNEXPECTED_NUMBER_OF_WORDS = 0xB
    DCSU_TX_MSG_RESP_UNEXPECTED_IMPORT = 0xC
    DCSU_TX_MSG_RESP_RANGE_NOT_INITIALIZED = 0xD
    DCSU_TX_MSG_RESP_INVALID_CONTROL_PARAMETER = 0x13
    DCSU_TX_MSG_RESP_INVALID_CONTROL_NUMBER = 0x14
    DCSU_TX_MSG_RESP_GENERIC_ERROR = 0xFE
    DCSU_TX_MSG_RESP_INVALID_COMMAND = 0xFF


class dcsu_rx_message_error(Enum):
    DCSU_RX_MSG_ERROR_SUCCESS = 0x1
    DCSU_RX_MSG_ERROR_GENERIC_FAILURE = 0x2


class provisioning_message_status(Enum):
    PROVISIONING_STATUS_SUCCESS_CONTINUE = 0x1
    PROVISIONING_STATUS_SUCCESS_COMPLETE = 0x2
    PROVISIONING_STATUS_ERROR = 0x3


class provisioning_message_report(Enum):
    PROVISIONING_REPORT_NO_MESSAGE = 0x0
    PROVISIONING_REPORT_RUN_BLOB = 0x11111111
    PROVISIONING_REPORT_SET_TP_MODE_PCI = 0x22221111
    PROVISIONING_REPORT_SET_TP_MODE_TCI = 0x22222222
    PROVISIONING_REPORT_BLOB_VALIDATED = 0x33333333
    PROVISIONING_REPORT_CM_PROVISIONING_DONE = 0x44444444
    PROVISIONING_REPORT_BL1_MAIN_PROVISIONING_DONE = 0x44445555
    PROVISIONING_REPORT_MANDATORY_CM_PROVISIONING_DONE = 0x55556666
    PROVISIONING_REPORT_MANDATORY_EARLY_DM_PROVISIONING_DONE = 0x66667777
    PROVISIONING_REPORT_OTHER_BLOB_DONE = 0x77778888
    PROVISIONING_REPORT_PARSE_PLAIN_DATA = 0x88889999
    PROVISIONING_REPORT_STEP_UPDATE_NON_ENDORSED_DM_ROTPKS = 0x9999AAAA
    PROVISIONING_REPORT_STEP_UPDATE_CM_ROTPKS = 0x9999BBBB
    PROVISIONING_REPORT_STEP_UPDATE_DM_ROTPKS = 0x9999CCCC
    PROVISIONING_REPORT_GENERATE_CERTIFICATE = 0xBBBBAAAA
    PROVISIONING_REPORT_VERIFY_CERTIFICATE = 0xCCCCAAAA


def tx_command_send(command: Enum, sw_def: int = None,
                    param1: int | None = None, data: bytes = None, size: int | None = None,
                    byte_order: str = "little", checksum: bool = True,
                    checksum_extra_words: list[int] | None = None):
    probe = _get_probe()
    assert _value_fits_in_bits(command.value, 8), "CMD must fit in 8 bits"
    command_word = command.value

    if sw_def is not None:
        assert not checksum, "SW_DEF cannot be provided if checksum enabled"
        assert _value_fits_in_bits(sw_def, 14), "SW_DEF must fit in 14 bits"
        command_word |= sw_def << 10

    if param1 is not None:
        assert _value_fits_in_bits(param1, 2), "PARAM1 must fit in 2 bits"
        command_word |= param1 << 8
    else:
        if data is not None:
            data_words = [int.from_bytes(chunk, byteorder=byte_order)
                          for chunk in _chunk_bytes(data, 4)]
            assert len(data_words) <= 4, "Data too large"

            if size is not None:
                assert len(data_words) == size, "Size does not match data"

            command_word |= ((len(data_words) - 1) & 0b11) << 8

            for register, word in zip(
                [f"DIAG_RX_DATA{i}" for i in range(len(data_words))],
                data_words,
            ):
                _write_register(probe, register, word)

            if checksum:
                checksum_value = _checksum_data(data, checksum_extra_words)
                command_word |= (checksum_value & 0x3FFF) << 10

        if data is None and size is not None:
            assert size <= 4, "Data too large"
            command_word |= ((size - 1) & 0b11) << 8

    logger.info("Sending command %s", command.name)
    _write_register(probe, "DIAG_RX_COMMAND", command_word)

    logger.info("Waiting for response")
    while (response := _read_register(probe, "DIAG_RX_COMMAND") >> 24) == 0:
        time.sleep(0.1)

    response = dcsu_tx_message_error(response)
    logger.info("Received response %s", response)
    return response


def tx_command_read_data(size: int, byte_order: str = "little"):
    probe = _get_probe()
    data_words = []

    for register in [f"DIAG_TX_DATA{i}" for i in range(size)]:
        data_words.append(_read_register(probe, register))

    return b"".join(
        word.to_bytes(length=4, byteorder=byte_order) for word in data_words
    )


def rx_wait_for_command(command: dcsu_rx_command):
    probe = _get_probe()
    logger.info("Waiting for command %s", command.name)
    while (received_command := _read_register(probe, "DIAG_TX_COMMAND") & 0xFF) == 0:
        time.sleep(0.1)

    assert command.value == received_command, (
        f"Unexpected command {dcsu_rx_command(received_command)} received"
    )


def rx_wait_for_any_command() -> dcsu_rx_command:
    probe = _get_probe()
    logger.info("Waiting for any command")
    while (received_command := _read_register(probe, "DIAG_TX_COMMAND") & 0xFF) == 0:
        time.sleep(0.1)

    return dcsu_rx_command(received_command)


def rx_command_receive(command: dcsu_rx_command) -> bytes | None:
    probe = _get_probe()
    rx_wait_for_command(command)

    if command in [
        dcsu_rx_command.DCSU_RX_COMMAND_EXPORT_DATA_NO_CHECKSUM,
        dcsu_rx_command.DCSU_RX_COMMAND_REPORT_STATUS,
    ]:
        data = bytes(0)
        data_word_size = (_read_register(probe, "DIAG_TX_COMMAND") >> 8) & 0b11

        for register in [f"DIAG_TX_DATA{i}" for i in range(data_word_size)]:
            data += _read_register(probe, register).to_bytes(4, "little")
    else:
        data = None

    _write_register(
        probe,
        "DIAG_TX_COMMAND",
        dcsu_rx_message_error.DCSU_RX_MSG_ERROR_SUCCESS.value << 24,
    )
    return data


def generate_soc_unique_id():
    return tx_command_send(dcsu_tx_command.DCSU_TX_COMMAND_GENERATE_SOC_UNIQUE_ID)


def write_family_id(family_id: bytes, byte_order: str = "little"):
    return tx_command_send(
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_FAMILY_ID,
        data=_normalize_data(family_id),
        byte_order=byte_order,
    )


def write_ieee_ecid(ieee_ecid: bytes, byte_order: str = "little"):
    return tx_command_send(
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_IEEE_ECID,
        data=_normalize_data(ieee_ecid),
        byte_order=byte_order,
    )


def compute_zc_soc_id():
    return tx_command_send(dcsu_tx_command.DCSU_TX_COMMAND_COMPUTE_ZC_SOC_IDS)


def read_family_id(byte_order: str = "little"):
    res = tx_command_send(
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_FAMILY_ID,
        size=1,
        byte_order=byte_order,
    )
    time.sleep(0.1)
    if res == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return res, tx_command_read_data(1, byte_order=byte_order)
    return res, None


def read_ieee_ecid(byte_order: str = "little"):
    res = tx_command_send(
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_IEEE_ECID,
        size=4,
        byte_order=byte_order,
    )
    time.sleep(0.1)
    if res == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return res, tx_command_read_data(4, byte_order=byte_order)
    return res, None


def write_soc_cfg_data(data: bytes, offset: int, byte_order: str = "little"):
    probe = _get_probe()
    _write_register(probe, "DIAG_RX_LARGE_PARAM", offset)
    return tx_command_send(
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_CONFIG_DATA,
        data=_normalize_data(data),
        byte_order=byte_order,
        checksum_extra_words=[offset],
    )


def compute_zc_soc_cfg():
    return tx_command_send(dcsu_tx_command.DCSU_TX_COMMAND_COMPUTE_ZC_SOC_CFG)


def read_soc_cfg_data(offset: int, size: int, byte_order: str = "little"):
    probe = _get_probe()
    _write_register(probe, "DIAG_RX_LARGE_PARAM", offset)
    res = tx_command_send(
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_CONFIG_DATA,
        size=size,
        byte_order=byte_order,
    )
    time.sleep(0.1)
    if res == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return res, tx_command_read_data(size, byte_order=byte_order)
    return res, None


def import_data(data: bytes | None = None, offset: int = 0,
                byte_order: str = "little", checksum: bool = False,
                data_file: str | None = None):
    probe = _get_probe()
    data_bytes = _read_import_data(data=data, data_file=data_file)
    data_chunks = _chunk_bytes(data_bytes, 16)
    command = (
        dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_CHECKSUM
        if checksum else
        dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_NO_CHECKSUM
    )

    for chunk in data_chunks:
        logger.info("@0x%s: 0x%s", hex(offset), chunk.hex())
        _write_register(probe, "DIAG_RX_LARGE_PARAM", offset)
        err = tx_command_send(
            command,
            data=chunk,
            byte_order=byte_order,
            checksum=checksum,
            checksum_extra_words=[offset] if checksum else None,
        )
        if err != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
            return err
        offset += 16

    return dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS


def complete_import():
    res = tx_command_send(dcsu_tx_command.DCSU_TX_COMMAND_COMPLETE_IMPORT_DATA)
    if res != dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return res

    while True:
        data = rx_command_receive(
            dcsu_rx_command.DCSU_RX_COMMAND_REPORT_STATUS)
        status = provisioning_message_status(
            int.from_bytes(data[0:4], "little"))

        match status:
            case provisioning_message_status.PROVISIONING_STATUS_SUCCESS_CONTINUE:
                report = provisioning_message_report(
                    int.from_bytes(data[4:8], "little"))
                logger.info("Status Report %s...", report)
            case provisioning_message_status.PROVISIONING_STATUS_SUCCESS_COMPLETE:
                report = provisioning_message_report(
                    int.from_bytes(data[4:8], "little"))
                logger.info("Final Status Report %s", report)
                return res
            case provisioning_message_status.PROVISIONING_STATUS_ERROR:
                report = provisioning_message_report(
                    int.from_bytes(data[4:8], "little"))
                err = int.from_bytes(data[8:12], "little")
                logger.error("Error Report %s: %s", report, hex(err))
                return err

        time.sleep(0.1)


def cancel_import():
    return tx_command_send(
        dcsu_tx_command.DCSU_TX_COMMAND_CANCEL_IMPORT_DATA_WITH_CHECKSUM,
    )


def read_cod_data(offset: int, size: int, byte_order: str = "little"):
    probe = _get_probe()
    _write_register(probe, "DIAG_RX_LARGE_PARAM", offset)
    res = tx_command_send(
        dcsu_tx_command.DCSU_TX_COMMAND_READ_COD_DATA,
        size=size,
        byte_order=byte_order,
    )
    time.sleep(0.1)
    if res == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return res, tx_command_read_data(size, byte_order=byte_order)
    return res, None


def read_ec_params(offset: int, size: int, byte_order: str = "little"):
    probe = _get_probe()
    _write_register(probe, "DIAG_RX_LARGE_PARAM", offset)
    res = tx_command_send(
        dcsu_tx_command.DCSU_TX_COMMAND_READ_EC_PARAMS,
        size=size,
        byte_order=byte_order,
    )
    time.sleep(0.1)
    if res == dcsu_tx_message_error.DCSU_TX_MSG_RESP_SUCCESS:
        return res, tx_command_read_data(size, byte_order=byte_order)
    return res, None


def import_ready():
    rx_command_receive(dcsu_rx_command.DCSU_RX_COMMAND_IMPORT_READY)
    return 0


def report_status():
    data = rx_command_receive(dcsu_rx_command.DCSU_RX_COMMAND_REPORT_STATUS)
    status = provisioning_message_status(int.from_bytes(data[0:4], "little"))

    match status:
        case provisioning_message_status.PROVISIONING_STATUS_SUCCESS_CONTINUE:
            report = provisioning_message_report(
                int.from_bytes(data[4:8], "little"))
            logger.info("Status Report %s...", report)
            return 0
        case provisioning_message_status.PROVISIONING_STATUS_SUCCESS_COMPLETE:
            report = provisioning_message_report(
                int.from_bytes(data[4:8], "little"))
            logger.info("Final Status Report %s", report)
            return 0
        case provisioning_message_status.PROVISIONING_STATUS_ERROR:
            report = provisioning_message_report(
                int.from_bytes(data[4:8], "little"))
            err = int.from_bytes(data[8:12], "little")
            logger.error("Error Report %s: %s", report, hex(err))
            return err


def export_data():
    probe = _get_probe()
    got_complete = False
    bytes_received = bytearray(200)
    max_len = 0
    offset = 0

    while not got_complete:
        received_command = rx_wait_for_any_command()
        if received_command == dcsu_rx_command.DCSU_RX_COMMAND_COMPLETE_EXPORT_DATA:
            got_complete = True

        if received_command == dcsu_rx_command.DCSU_RX_COMMAND_EXPORT_DATA_NO_CHECKSUM:
            offset = _read_register(probe, "DIAG_TX_LARGE_PARAM")

        data = rx_command_receive(received_command)
        if data is not None:
            max_len = offset + len(data)
            bytes_received[offset:max_len] = data

    return bytes(bytes_received[:max_len])


def set_ps_fc(value: int, number: int):
    return tx_command_send(
        dcsu_tx_command.DCSU_TX_COMMAND_SET_PS_FC,
        param1=value,
        sw_def=number,
    ), None


def set_se_dev(value: int):
    return tx_command_send(
        dcsu_tx_command.DCSU_TX_COMMAND_SET_SE_DEV,
        param1=value,
    ), None


def set_feature_control(value: bytes, byte_order: str = "little"):
    probe = _get_probe()
    encoded_value = int.from_bytes(
        _normalize_data(value), byteorder=byte_order)
    _write_register(probe, "DIAG_RX_LARGE_PARAM", encoded_value)
    return tx_command_send(dcsu_tx_command.DCSU_TX_COMMAND_SET_FEATURE_CTRL), None


def dcsu_command(command, **kwargs):
    dcsu_command_handlers = {
        dcsu_tx_command.DCSU_TX_COMMAND_GENERATE_SOC_UNIQUE_ID: generate_soc_unique_id,
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_FAMILY_ID: write_family_id,
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_IEEE_ECID: write_ieee_ecid,
        dcsu_tx_command.DCSU_TX_COMMAND_COMPUTE_ZC_SOC_IDS: compute_zc_soc_id,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_FAMILY_ID: read_family_id,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_IEEE_ECID: read_ieee_ecid,
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_CONFIG_DATA: write_soc_cfg_data,
        dcsu_tx_command.DCSU_TX_COMMAND_COMPUTE_ZC_SOC_CFG: compute_zc_soc_cfg,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_CONFIG_DATA: read_soc_cfg_data,
        dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_NO_CHECKSUM: (
            lambda **k: import_data(checksum=False, **k)
        ),
        dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_CHECKSUM: (
            lambda **k: import_data(checksum=True, **k)
        ),
        dcsu_tx_command.DCSU_TX_COMMAND_COMPLETE_IMPORT_DATA: complete_import,
        dcsu_tx_command.DCSU_TX_COMMAND_CANCEL_IMPORT_DATA_WITH_CHECKSUM: cancel_import,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_COD_DATA: read_cod_data,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_EC_PARAMS: read_ec_params,
        dcsu_rx_command.DCSU_RX_COMMAND_IMPORT_READY: import_ready,
        dcsu_rx_command.DCSU_RX_COMMAND_REPORT_STATUS: report_status,
        dcsu_rx_command.DCSU_RX_COMMAND_EXPORT_DATA_NO_CHECKSUM: export_data,
        dcsu_tx_command.DCSU_TX_COMMAND_SET_SE_DEV: set_se_dev,
        dcsu_tx_command.DCSU_TX_COMMAND_SET_PS_FC: set_ps_fc,
        dcsu_tx_command.DCSU_TX_COMMAND_SET_FEATURE_CTRL: set_feature_control,
    }
    return dcsu_command_handlers[command](**kwargs)


def _add_common_parser_args(parser):
    parser.add_argument(
        "--log_level",
        help="log level",
        required=False,
        default="ERROR",
        choices=logging._levelToName.values(),
    )


def _add_byte_order_arg(parser):
    parser.add_argument(
        "--byte-order",
        dest="byte_order",
        choices=["little", "big"],
        default="little",
    )


def _add_data_arg(parser, *, required=False):
    arg_utils = importlib.import_module("tfm_tools.arg_utils")
    parser.add_argument("--data", help="binary file path or hex data payload",
                        type=arg_utils.arg_type_bytes, required=required)


def _print_result(result):
    if isinstance(result, tuple):
        status, data = result
        print(status.name if isinstance(status, Enum) else status)
        if data is not None:
            print(data.hex())
    elif isinstance(result, Enum):
        print(result.name)
    elif isinstance(result, bytes):
        print(result.hex())
    else:
        print(result)


def _make_command_match():
    return {
        dcsu_tx_command.DCSU_TX_COMMAND_GENERATE_SOC_UNIQUE_ID.name:
            lambda args: generate_soc_unique_id(),
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_FAMILY_ID.name:
            lambda args: write_family_id(family_id=_normalize_data(args.data),
                                         byte_order=args.byte_order),
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_IEEE_ECID.name:
            lambda args: write_ieee_ecid(ieee_ecid=_normalize_data(args.data),
                                         byte_order=args.byte_order),
        dcsu_tx_command.DCSU_TX_COMMAND_COMPUTE_ZC_SOC_IDS.name:
            lambda args: compute_zc_soc_id(),
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_FAMILY_ID.name:
            lambda args: read_family_id(byte_order=args.byte_order),
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_IEEE_ECID.name:
            lambda args: read_ieee_ecid(byte_order=args.byte_order),
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_CONFIG_DATA.name:
            lambda args: write_soc_cfg_data(data=_normalize_data(args.data),
                                            offset=args.offset, byte_order=args.byte_order),
        dcsu_tx_command.DCSU_TX_COMMAND_COMPUTE_ZC_SOC_CFG.name:
            lambda args: compute_zc_soc_cfg(),
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_CONFIG_DATA.name:
            lambda args: read_soc_cfg_data(offset=args.offset, size=args.size,
                                           byte_order=args.byte_order),
        dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_NO_CHECKSUM.name:
            lambda args: import_data(data=args.data,
                                     data_file=getattr(
                                         args, "data_file", None),
                                     offset=args.offset,
                                     byte_order=args.byte_order, checksum=False),
        dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_CHECKSUM.name:
            lambda args: import_data(data=args.data,
                                     data_file=getattr(
                                         args, "data_file", None),
                                     offset=args.offset,
                                     byte_order=args.byte_order, checksum=True),
        dcsu_tx_command.DCSU_TX_COMMAND_COMPLETE_IMPORT_DATA.name:
            lambda args: complete_import(),
        dcsu_tx_command.DCSU_TX_COMMAND_CANCEL_IMPORT_DATA_WITH_CHECKSUM.name:
            lambda args: cancel_import(),
        dcsu_tx_command.DCSU_TX_COMMAND_READ_COD_DATA.name:
            lambda args: read_cod_data(offset=args.offset, size=args.size,
                                       byte_order=args.byte_order),
        dcsu_tx_command.DCSU_TX_COMMAND_READ_EC_PARAMS.name:
            lambda args: read_ec_params(offset=args.offset, size=args.size,
                                        byte_order=args.byte_order),
        dcsu_rx_command.DCSU_RX_COMMAND_IMPORT_READY.name:
            lambda args: import_ready(),
        dcsu_rx_command.DCSU_RX_COMMAND_REPORT_STATUS.name:
            lambda args: report_status(),
        dcsu_rx_command.DCSU_RX_COMMAND_EXPORT_DATA_NO_CHECKSUM.name:
            lambda args: export_data(),
        dcsu_tx_command.DCSU_TX_COMMAND_SET_SE_DEV.name:
            lambda args: set_se_dev(value=args.value),
        dcsu_tx_command.DCSU_TX_COMMAND_SET_PS_FC.name:
            lambda args: set_ps_fc(value=args.value, number=args.number),
        dcsu_tx_command.DCSU_TX_COMMAND_SET_FEATURE_CTRL.name:
            lambda args: set_feature_control(value=_normalize_data(args.data),
                                             byte_order=args.byte_order),
    }


def execute_command(args: argparse.Namespace):
    command_match = _make_command_match()
    return command_match[args.command](args)


def main():
    command_match = _make_command_match()

    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description="Interact with the DCSU communications protocol over probe.py backends.",
    )
    subparsers = parser.add_subparsers(
        help="Which action to perform", dest="command")
    parsers = {
        command: subparsers.add_parser(
            command,
            formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        )
        for command in command_match.keys()
    }

    _add_common_parser_args(parser)
    probe = probe_module.probe_from_argument_parser(parser)

    for command in [
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_FAMILY_ID.name,
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_IEEE_ECID.name,
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_CONFIG_DATA.name,
        dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_NO_CHECKSUM.name,
        dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_CHECKSUM.name,
        dcsu_tx_command.DCSU_TX_COMMAND_SET_FEATURE_CTRL.name,
    ]:
        _add_data_arg(parsers[command], required=True)

    for command in [
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_FAMILY_ID.name,
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_IEEE_ECID.name,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_FAMILY_ID.name,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_IEEE_ECID.name,
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_CONFIG_DATA.name,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_CONFIG_DATA.name,
        dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_NO_CHECKSUM.name,
        dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_CHECKSUM.name,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_COD_DATA.name,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_EC_PARAMS.name,
        dcsu_tx_command.DCSU_TX_COMMAND_SET_FEATURE_CTRL.name,
    ]:
        _add_byte_order_arg(parsers[command])

    for command in [
        dcsu_tx_command.DCSU_TX_COMMAND_WRITE_SOC_CONFIG_DATA.name,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_CONFIG_DATA.name,
        dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_NO_CHECKSUM.name,
        dcsu_tx_command.DCSU_TX_COMMAND_IMPORT_DATA_CHECKSUM.name,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_COD_DATA.name,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_EC_PARAMS.name,
    ]:
        parsers[command].add_argument(
            "--offset", type=lambda x: int(x, 0), required=True)

    for command in [
        dcsu_tx_command.DCSU_TX_COMMAND_READ_SOC_CONFIG_DATA.name,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_COD_DATA.name,
        dcsu_tx_command.DCSU_TX_COMMAND_READ_EC_PARAMS.name,
    ]:
        parsers[command].add_argument(
            "--size", type=lambda x: int(x, 0), required=True)

    for command in [
        dcsu_tx_command.DCSU_TX_COMMAND_SET_SE_DEV.name,
        dcsu_tx_command.DCSU_TX_COMMAND_SET_PS_FC.name,
    ]:
        parsers[command].add_argument(
            "--value", type=lambda x: int(x, 0), required=True)

    for command in [dcsu_tx_command.DCSU_TX_COMMAND_SET_PS_FC.name]:
        parsers[command].add_argument(
            "--number", type=lambda x: int(x, 0), required=True)

    args = parser.parse_args()

    logging.basicConfig(level=args.log_level)
    probe.setup_from_args(args)
    probe_module.set_probe(probe)

    result = execute_command(args)

    _print_result(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
