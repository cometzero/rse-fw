/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef _TFM_UTILS_H_
#define _TFM_UTILS_H_

#include <stddef.h>
#include <stdint.h>

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(arr) (sizeof(arr)/sizeof(arr[0]))
#endif /* ARRAY_SIZE */

#ifndef IOVEC_LEN
#define IOVEC_LEN(x) ((uint32_t)ARRAY_SIZE(x))
#endif /* IOVEC_LEN */

#ifndef ALIGN_UP
#define ALIGN_UP(num, align)    ((num) + ((align) - ((num) % (align))) % (align))
#endif /* ALIGN_UP */

#ifndef ALIGN_DOWN
#define ALIGN_DOWN(num, align)  ((num) - ((num) % (align)))
#endif /* ALIGN_DOWN */

#ifndef NUM_OF_DIGITS
#define NUM_OF_DIGITS(max) \
    ((max) < 10ULL ? 1 : \
     (max) < 100ULL ? 2 : \
     (max) < 1000ULL ? 3 : \
     (max) < 10000ULL ? 4 : \
     (max) < 100000ULL ? 5 : \
     (max) < 1000000ULL ? 6 : \
     (max) < 10000000ULL ? 7 : \
     (max) < 100000000ULL ? 8 : \
     (max) < 1000000000ULL ? 9 : 10)
#endif /* NUM_OF_DIGITS */

#endif /*_TFM_UTILS_H_*/

