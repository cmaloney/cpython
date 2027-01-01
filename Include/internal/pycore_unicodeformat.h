#ifndef Py_INTERNAL_UNICODEFORMAT_H
#define Py_INTERNAL_UNICODEFORMAT_H
#ifdef __cplusplus
extern "C" {
#endif

#ifndef Py_BUILD_CORE
#  error "this header requires Py_BUILD_CORE define"
#endif

/* _PyUnicode_FORMAT(format, ...) is PyUnicode_FromFormat() for a few hot calls
   in the core.  The compiler parses the format, so only the calls that write
   to the _PyUnicodeWriter are left.  Each call costs a few hundred bytes of
   code: use PyUnicode_FromFormat() unless a benchmark shows a gain.

   The format must be a string literal, with 1 to _PyUnicode_FORMAT_MAX_ARGS
   arguments.  Define _PyUnicode_FORMAT_STRICT to make the compiler reject a
   conversion that isn't supported here or doesn't match its argument.

   How it folds: the macro puts the arguments in an array, so the loop in
   _PyUnicode_FormatInline() has a constant trip count.  The pragma asks for
   that loop to be unrolled completely, and then the position in the format is
   a constant in each copy of the body.  Other compilers, and builds without
   optimization, call PyUnicode_FromFormat(). */

#define _PyUnicode_FORMAT_MAX_ARGS 8

#if (defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 8)) \
    && defined(__OPTIMIZE__) && !defined(Py_DEBUG) \
    && !defined(_PyUnicode_FORMAT_DISABLE)

#include "pycore_format.h"        // F_ZERO
#include "pycore_unicodeobject.h" // _PyUnicodeWriter_WriteStr()

// Shared with PyUnicode_FromFormat(), in unicodeobject.c
extern int _PyUnicodeWriter_FormatInt(_PyUnicodeWriter *writer,
                                      uintmax_t value, int negative, char conv,
                                      Py_ssize_t width, Py_ssize_t precision,
                                      int flags);
extern int _PyUnicodeWriter_FormatPointer(_PyUnicodeWriter *writer, void *ptr);
extern int _PyUnicodeWriter_FormatUTF8(_PyUnicodeWriter *writer,
                                       const char *str, Py_ssize_t precision);
extern int _PyUnicodeWriter_FormatObject(_PyUnicodeWriter *writer,
                                         PyObject *obj, char conv);

// Set SystemError and return -1.  When the format folds, a call is left only if
// the format is wrong.  Some builds don't fold, such as -Og and GCC's ASan:
// they parse the format at run time.  So this is an error only on request.
extern int _PyUnicode_BadFormat(void)
#ifdef _PyUnicode_FORMAT_STRICT
    __attribute__((error("format not folded, or doesn't match its arguments")))
#endif
    ;

typedef struct {
    char kind;          // 'i': integer, 's': char*, 'O': any other pointer
    intptr_t value;
} _PyUnicode_FormatArg;

#define _PyUnicode_FORMAT_ARG(X)                                        \
    {_Generic((X), char: 'i', signed char: 'i', unsigned char: 'i',     \
              short: 'i', unsigned short: 'i', int: 'i',                \
              unsigned int: 'i', long: 'i', unsigned long: 'i',         \
              long long: 'i', unsigned long long: 'i',                  \
              char *: 's', const char *: 's', default: 'O'),            \
     (intptr_t)(X)}

// Py_ISDIGIT() reads a table, so it doesn't fold.
#define _PyUnicode_IS_DIGIT(C) ('0' <= (C) && (C) <= '9')

static inline Py_ALWAYS_INLINE int
_PyUnicode_FormatOne(_PyUnicodeWriter *writer, const char **format,
                     _PyUnicode_FormatArg arg)
{
    const char *f = *format + 1;
    int flags = 0;
    Py_ssize_t width = -1, precision = -1;
    if (*f == '0') {
        flags = F_ZERO;
        f++;
    }
    if (_PyUnicode_IS_DIGIT(*f)) {
        width = *f++ - '0';
    }
    if (*f == '.') {
        // Up to 3 digits
        precision = 0;
        f++;
        if (_PyUnicode_IS_DIGIT(*f)) precision = *f++ - '0';
        if (_PyUnicode_IS_DIGIT(*f)) precision = precision * 10 + *f++ - '0';
        if (_PyUnicode_IS_DIGIT(*f)) precision = precision * 10 + *f++ - '0';
    }
    char size = 0;
    if (*f == 'l' || *f == 'z') {
        size = *f++;
    }
    *format = f + 1;
    if (f[0] && !f[1]) {
        writer->overallocate = 0;
    }

    switch (*f) {
    case 'd': {
        if (arg.kind != 'i') {
            break;
        }
        intptr_t v = size == 'z' ? arg.value
                     : size ? (long)arg.value : (int)arg.value;
        return _PyUnicodeWriter_FormatInt(
            writer, v < 0 ? 0 - (uintmax_t)v : (uintmax_t)v, v < 0,
            'd', width, precision, flags);
    }
    case 'u': case 'x': case 'X':
        if (arg.kind != 'i') {
            break;
        }
        return _PyUnicodeWriter_FormatInt(
            writer, size == 'z' ? (size_t)arg.value
                    : size ? (unsigned long)arg.value
                    : (unsigned int)arg.value, 0,
            *f, width, precision, flags);
    case 'c':
        if (arg.kind != 'i' || width >= 0) {
            break;
        }
        return _PyUnicodeWriter_WriteChar(writer, (Py_UCS4)arg.value);
    case 's':
        if (arg.kind != 's' || width >= 0 || size) {
            break;
        }
        return _PyUnicodeWriter_FormatUTF8(writer, (const char *)arg.value,
                                           precision);
    case 'p':
        if (arg.kind == 'i' || width >= 0) {
            break;
        }
        return _PyUnicodeWriter_FormatPointer(writer, (void *)arg.value);
    case 'U':
        if (arg.kind != 'O' || width >= 0 || precision >= 0) {
            break;
        }
        return _PyUnicodeWriter_WriteStr(writer, (PyObject *)arg.value);
    case 'S': case 'R':
        if (arg.kind != 'O' || width >= 0 || precision >= 0) {
            break;
        }
        return _PyUnicodeWriter_FormatObject(writer, (PyObject *)arg.value, *f);
    }
    return _PyUnicode_BadFormat();
}

static inline Py_ALWAYS_INLINE int
_PyUnicode_FormatLiteral(_PyUnicodeWriter *writer, const char **format)
{
    const char *f = *format;
    const char *end = strchr(f, '%');
    Py_ssize_t len = end ? end - f : (Py_ssize_t)strlen(f);
    *format = f + len;
    if (len == 0) {
        return 0;
    }
    return _PyUnicodeWriter_WriteASCIIString(writer, f, len);
}

static inline Py_ALWAYS_INLINE PyObject *
_PyUnicode_FormatInline(const char *format, const _PyUnicode_FormatArg *args,
                        int nargs)
{
    _PyUnicodeWriter writer;
    _PyUnicodeWriter_Init(&writer);
    writer.min_length = strlen(format) + 100;
    writer.overallocate = 1;

    // The count is a ceiling: nargs is always a constant and never larger.
    _Pragma("GCC unroll 8")
    for (int i = 0; i < nargs; i++) {
        if (_PyUnicode_FormatLiteral(&writer, &format) < 0) {
            goto error;
        }
        if (*format != '%') {
            _PyUnicode_BadFormat();     // more arguments than conversions
            goto error;
        }
        if (_PyUnicode_FormatOne(&writer, &format, args[i]) < 0) {
            goto error;
        }
    }
    writer.overallocate = 0;
    if (_PyUnicode_FormatLiteral(&writer, &format) < 0) {
        goto error;
    }
    if (*format) {
        _PyUnicode_BadFormat();         // more conversions than arguments
        goto error;
    }
    return _PyUnicodeWriter_Finish(&writer);

error:
    _PyUnicodeWriter_Dealloc(&writer);
    return NULL;
}

#define _PyUnicode_ARGS1(A) _PyUnicode_FORMAT_ARG(A)
#define _PyUnicode_ARGS2(A, ...) _PyUnicode_FORMAT_ARG(A), _PyUnicode_ARGS1(__VA_ARGS__)
#define _PyUnicode_ARGS3(A, ...) _PyUnicode_FORMAT_ARG(A), _PyUnicode_ARGS2(__VA_ARGS__)
#define _PyUnicode_ARGS4(A, ...) _PyUnicode_FORMAT_ARG(A), _PyUnicode_ARGS3(__VA_ARGS__)
#define _PyUnicode_ARGS5(A, ...) _PyUnicode_FORMAT_ARG(A), _PyUnicode_ARGS4(__VA_ARGS__)
#define _PyUnicode_ARGS6(A, ...) _PyUnicode_FORMAT_ARG(A), _PyUnicode_ARGS5(__VA_ARGS__)
#define _PyUnicode_ARGS7(A, ...) _PyUnicode_FORMAT_ARG(A), _PyUnicode_ARGS6(__VA_ARGS__)
#define _PyUnicode_ARGS8(A, ...) _PyUnicode_FORMAT_ARG(A), _PyUnicode_ARGS7(__VA_ARGS__)
#define _PyUnicode_PICK(_1, _2, _3, _4, _5, _6, _7, _8, NAME, ...) NAME
#define _PyUnicode_ARGS(...) \
    _PyUnicode_PICK(__VA_ARGS__, _PyUnicode_ARGS8, _PyUnicode_ARGS7, \
                    _PyUnicode_ARGS6, _PyUnicode_ARGS5, _PyUnicode_ARGS4, \
                    _PyUnicode_ARGS3, _PyUnicode_ARGS2, _PyUnicode_ARGS1, \
                    0)(__VA_ARGS__)

#define _PyUnicode_FORMAT(FORMAT, ...) \
    _PyUnicode_FormatInline( \
        "" FORMAT, (const _PyUnicode_FormatArg[]){_PyUnicode_ARGS(__VA_ARGS__)}, \
        Py_ARRAY_LENGTH(((const _PyUnicode_FormatArg[]){_PyUnicode_ARGS(__VA_ARGS__)})))

#else
#  define _PyUnicode_FORMAT PyUnicode_FromFormat
#endif

#ifdef __cplusplus
}
#endif
#endif /* !Py_INTERNAL_UNICODEFORMAT_H */
