/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint64_t key;
    uint64_t count;
    unsigned char used;
} pc_count_entry;

typedef struct {
    pc_count_entry *entries;
    size_t capacity;
    size_t size;
} pc_count_map;

static const unsigned char sync_packet[] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
};

static uint64_t read_le32(const unsigned char *data)
{
    return (uint64_t)data[0]
        | ((uint64_t)data[1] << 8)
        | ((uint64_t)data[2] << 16)
        | ((uint64_t)data[3] << 24);
}

static uint64_t read_le64(const unsigned char *data)
{
    return (uint64_t)data[0]
        | ((uint64_t)data[1] << 8)
        | ((uint64_t)data[2] << 16)
        | ((uint64_t)data[3] << 24)
        | ((uint64_t)data[4] << 32)
        | ((uint64_t)data[5] << 40)
        | ((uint64_t)data[6] << 48)
        | ((uint64_t)data[7] << 56);
}

static uint64_t hash_u64(uint64_t value)
{
    value ^= value >> 33;
    value *= 0xff51afd7ed558ccdULL;
    value ^= value >> 33;
    value *= 0xc4ceb9fe1a85ec53ULL;
    value ^= value >> 33;
    return value;
}

static int pc_count_map_init(pc_count_map *map, size_t capacity)
{
    map->entries = PyMem_Calloc(capacity, sizeof(*map->entries));
    if (map->entries == NULL) {
        PyErr_NoMemory();
        return -1;
    }

    map->capacity = capacity;
    map->size = 0;
    return 0;
}

static void pc_count_map_free(pc_count_map *map)
{
    PyMem_Free(map->entries);
    map->entries = NULL;
    map->capacity = 0;
    map->size = 0;
}

static int pc_count_map_grow(pc_count_map *map)
{
    pc_count_entry *old_entries = map->entries;
    size_t old_capacity = map->capacity;
    size_t new_capacity = old_capacity * 2;
    size_t i;

    if (pc_count_map_init(map, new_capacity) < 0) {
        map->entries = old_entries;
        map->capacity = old_capacity;
        return -1;
    }

    for (i = 0; i < old_capacity; ++i) {
        size_t index;

        if (!old_entries[i].used) {
            continue;
        }

        index = (size_t)(hash_u64(old_entries[i].key) & (new_capacity - 1));
        while (map->entries[index].used) {
            index = (index + 1) & (new_capacity - 1);
        }

        map->entries[index] = old_entries[i];
        map->size += 1;
    }

    PyMem_Free(old_entries);
    return 0;
}

static int pc_count_map_increment(pc_count_map *map, uint64_t key)
{
    size_t index;

    if ((map->size + 1) * 10 >= map->capacity * 7) {
        if (pc_count_map_grow(map) < 0) {
            return -1;
        }
    }

    index = (size_t)(hash_u64(key) & (map->capacity - 1));
    while (map->entries[index].used) {
        if (map->entries[index].key == key) {
            map->entries[index].count += 1;
            return 0;
        }
        index = (index + 1) & (map->capacity - 1);
    }

    map->entries[index].used = 1;
    map->entries[index].key = key;
    map->entries[index].count = 1;
    map->size += 1;
    return 0;
}

static PyObject *build_hits_dict(const pc_count_map *map)
{
    PyObject *hits_dict = PyDict_New();
    size_t i;

    if (hits_dict == NULL) {
        return NULL;
    }

    for (i = 0; i < map->capacity; ++i) {
        PyObject *key_obj;
        PyObject *value_obj;

        if (!map->entries[i].used) {
            continue;
        }

        key_obj = PyLong_FromUnsignedLongLong(map->entries[i].key);
        value_obj = PyLong_FromUnsignedLongLong(map->entries[i].count);
        if (key_obj == NULL || value_obj == NULL) {
            Py_XDECREF(key_obj);
            Py_XDECREF(value_obj);
            Py_DECREF(hits_dict);
            return NULL;
        }

        if (PyDict_SetItem(hits_dict, key_obj, value_obj) < 0) {
            Py_DECREF(key_obj);
            Py_DECREF(value_obj);
            Py_DECREF(hits_dict);
            return NULL;
        }

        Py_DECREF(key_obj);
        Py_DECREF(value_obj);
    }

    return hits_dict;
}

static PyObject *decode_trace_payload(PyObject *self,
                                      PyObject *args,
                                      PyObject *kwargs)
{
    static const char * const kwlist[] = {
        "payload",
        "last_pc",
        "last_iset",
        NULL,
    };
    Py_buffer payload_view;
    PyObject *last_pc_obj = Py_None;
    PyObject *last_iset_obj = Py_None;
    pc_count_map hits = {0};
    const unsigned char *payload;
    Py_ssize_t payload_len;
    Py_ssize_t index = 0;
    uint64_t last_pc = 0;
    unsigned long last_iset = 0;
    unsigned long long instructions = 0;
    int have_last_pc = 0;
    int have_last_iset = 0;
    PyObject *result = NULL;
    PyObject *hits_dict = NULL;
    PyObject *last_pc_py = NULL;
    PyObject *last_iset_py = NULL;
    PyObject *instructions_py = NULL;

    (void)self;

    if (!PyArg_ParseTupleAndKeywords(args,
                                     kwargs,
                                     "y*|OO",
                                     (char **)(uintptr_t)kwlist,
                                     &payload_view,
                                     &last_pc_obj,
                                     &last_iset_obj)) {
        return NULL;
    }

    if (pc_count_map_init(&hits, 4096) < 0) {
        PyBuffer_Release(&payload_view);
        return NULL;
    }

    if (last_pc_obj != Py_None) {
        last_pc = PyLong_AsUnsignedLongLong(last_pc_obj);
        if (PyErr_Occurred()) {
            goto done;
        }
        have_last_pc = 1;
    }

    if (last_iset_obj != Py_None) {
        last_iset = PyLong_AsUnsignedLong(last_iset_obj);
        if (PyErr_Occurred()) {
            goto done;
        }
        have_last_iset = 1;
    }

    payload = (const unsigned char *)payload_view.buf;
    payload_len = payload_view.len;

    while (index < payload_len) {
        unsigned char byte = payload[index];

        if (byte == 0x00
                && index + (Py_ssize_t)sizeof(sync_packet) <= payload_len
                && memcmp(payload + index, sync_packet, sizeof(sync_packet)) == 0) {
            index += (Py_ssize_t)sizeof(sync_packet);
            continue;
        }

        if (byte == 0x01) {
            if (index + 8 > payload_len) {
                PyErr_Format(PyExc_ValueError,
                             "Truncated INST_32 packet at payload offset %zd",
                             index);
                goto done;
            }
            last_pc = read_le32(payload + index + 1);
            last_iset = (unsigned long)payload[index + 5];
            have_last_pc = 1;
            have_last_iset = 1;
            if (pc_count_map_increment(&hits, last_pc) < 0) {
                goto done;
            }
            instructions += 1;
            index += 8;
            continue;
        }

        if (byte == 0x02) {
            if (index + 12 > payload_len) {
                PyErr_Format(PyExc_ValueError,
                             "Truncated INST_64 packet at payload offset %zd",
                             index);
                goto done;
            }
            last_pc = read_le64(payload + index + 1);
            last_iset = (unsigned long)payload[index + 9];
            have_last_pc = 1;
            have_last_iset = 1;
            if (pc_count_map_increment(&hits, last_pc) < 0) {
                goto done;
            }
            instructions += 1;
            index += 12;
            continue;
        }

        if (byte == 0x04) {
            if (index + 4 > payload_len) {
                PyErr_Format(PyExc_ValueError,
                             "Truncated EXCEPTION packet at payload offset %zd",
                             index);
                goto done;
            }
            index += 4;
            continue;
        }

        if (byte == 0x05) {
            index += 1;
            continue;
        }

        if ((byte & 0x07) == 0x03) {
            int8_t signed_byte;
            int64_t step_bytes;

            if (!have_last_pc) {
                PyErr_Format(PyExc_ValueError,
                             "CONT packet before any instruction at payload offset %zd",
                             index);
                goto done;
            }

            signed_byte = (int8_t)byte;
            step_bytes = (have_last_iset && (last_iset == 0 || last_iset == 4)) ? 4 : 2;
            last_pc = (uint64_t)((int64_t)last_pc
                                 + ((int64_t)(signed_byte >> 3) * step_bytes));
            if (pc_count_map_increment(&hits, last_pc) < 0) {
                goto done;
            }
            instructions += 1;
            index += 1;
            continue;
        }

        PyErr_Format(PyExc_ValueError,
                     "Unknown TRACE_DATA packet 0x%02x at payload offset %zd",
                     (unsigned int)byte,
                     index);
        goto done;
    }

    hits_dict = build_hits_dict(&hits);
    if (hits_dict == NULL) {
        goto done;
    }

    if (have_last_pc) {
        last_pc_py = PyLong_FromUnsignedLongLong(last_pc);
    } else {
        last_pc_py = Py_NewRef(Py_None);
    }
    if (last_pc_py == NULL) {
        goto done;
    }

    if (have_last_iset) {
        last_iset_py = PyLong_FromUnsignedLong(last_iset);
    } else {
        last_iset_py = Py_NewRef(Py_None);
    }
    if (last_iset_py == NULL) {
        goto done;
    }

    instructions_py = PyLong_FromUnsignedLongLong(instructions);
    if (instructions_py == NULL) {
        goto done;
    }

    result = PyTuple_Pack(4, last_pc_py, last_iset_py, hits_dict, instructions_py);

done:
    Py_XDECREF(hits_dict);
    Py_XDECREF(last_pc_py);
    Py_XDECREF(last_iset_py);
    Py_XDECREF(instructions_py);
    pc_count_map_free(&hits);
    PyBuffer_Release(&payload_view);
    return result;
}

static PyMethodDef methods[] = {
    {
        "decode_trace_payload",
        (PyCFunction)decode_trace_payload,
        METH_VARARGS | METH_KEYWORDS,
        "Decode a TRACE_DATA payload into PC hit counts and updated trace state.",
    },
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT,
    "_iris_trace_decoder",
    "Native IRIS trace payload decoder.",
    -1,
    methods,
};

PyMODINIT_FUNC PyInit__iris_trace_decoder(void)
{
    return PyModule_Create(&module);
}
