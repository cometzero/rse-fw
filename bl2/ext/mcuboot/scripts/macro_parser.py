#! /usr/bin/env python3
#
# Copyright (c) 2019-2024, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
#
import re
import os


def _find_matching_bracket(expression, start):
    depth = 1

    for index in range(start + 1, len(expression)):
        if expression[index] == '(':
            depth += 1
        elif expression[index] == ')':
            depth -= 1
            if depth == 0:
                return index

    return -1


def _find_top_level_ternary(expression):
    depth = 0
    question_index = -1
    nested_ternaries = 0

    for index, character in enumerate(expression):
        if character == '(':
            depth += 1
        elif character == ')':
            depth -= 1
        elif depth == 0 and character == '?':
            if question_index < 0:
                question_index = index
            else:
                nested_ternaries += 1
        elif depth == 0 and character == ':' and question_index >= 0:
            if nested_ternaries == 0:
                return question_index, index
            nested_ternaries -= 1

    return None


def _convert_c_ternary(expression):
    converted = []
    index = 0

    while index < len(expression):
        if expression[index] == '(':
            end_index = _find_matching_bracket(expression, index)
            if end_index < 0:
                converted.append(expression[index:])
                break

            inner_expression = _convert_c_ternary(
                expression[index + 1:end_index])
            converted.append("(" + inner_expression + ")")
            index = end_index + 1
        else:
            converted.append(expression[index])
            index += 1

    expression = "".join(converted)
    ternary = _find_top_level_ternary(expression)
    if ternary is None:
        return expression

    question_index, colon_index = ternary
    condition = _convert_c_ternary(expression[:question_index].strip())
    true_value = _convert_c_ternary(
        expression[question_index + 1:colon_index].strip())
    false_value = _convert_c_ternary(expression[colon_index + 1:].strip())

    return "(({}) if ({}) else ({}))".format(
        true_value, condition, false_value)


# Opens a file that contains the macro of interest, then finds the macro with
# a regular expression, parses the expression that is defined for the given
# macro. Lastly it evaluates the expression with the eval function
def evaluate_macro(file, regexp, matchGroupKey, matchGroupData, bracketless=False):
    regexp_compiled = re.compile(regexp)

    if os.path.isabs(file):
        configFile = file
    else:
        scriptsDir = os.path.dirname(os.path.abspath(__file__))
        configFile = os.path.join(scriptsDir, file)

    macroValue = {}
    with open(configFile, 'r') as macros_preprocessed_file:
        for line in macros_preprocessed_file:
            if bracketless:
                line = line.replace("(", "")
                line = line.replace(")", "")
            line = line.replace(",", "")
            m = regexp_compiled.match(line)
            if m is not None:
                macroValue[m.group(matchGroupKey)] = eval(
                    _convert_c_ternary(m.group(matchGroupData)))

    if (matchGroupKey == 0 and not macroValue):
        macroValue["None"] = None

    return list(macroValue.values())[0] if (matchGroupKey == 0) else macroValue
