/*[clinic input]
preserve
[clinic start generated code]*/

#if defined(Py_BUILD_CORE) && !defined(Py_BUILD_CORE_MODULE)
#  include "pycore_gc.h"          // PyGC_Head
#endif
#include "pycore_abstract.h"      // _Py_convert_optional_to_ssize_t()
#include "pycore_critical_section.h"// Py_BEGIN_CRITICAL_SECTION()
#include "pycore_long.h"          // _PyLong_UnsignedShort_Converter()
#include "pycore_modsupport.h"    // _PyArg_CheckPositional()
#include "pycore_runtime.h"       // _Py_ID()
#include "pycore_tuple.h"         // _PyTuple_ITEMS()
#include "pycore_unicodeobject.h" // _PyUnicode_AsUTF8NoNUL()

PyDoc_STRVAR(lone_kwds__doc__,
"lone_kwds($module, /, **kwds)\n"
"--\n"
"\n");

#define LONE_KWDS_METHODDEF    \
    {"lone_kwds", _PyCFunction_CAST(lone_kwds), METH_FASTCALL|METH_KEYWORDS, lone_kwds__doc__},

static PyObject *
lone_kwds_impl(PyObject *module, PyObject *kwds);

static PyObject *
lone_kwds(PyObject *module, PyObject *const *args, Py_ssize_t nargs, PyObject *kwnames)
{
    PyObject *return_value = NULL;
    PyObject *__clinic_kwds = NULL;

    if (!_PyArg_NoPositionalStack("lone_kwds", nargs)) {
        goto exit;
    }
    if (kwnames != NULL) {
        __clinic_kwds = _PyStack_AsDict(args + nargs, kwnames);
        if (__clinic_kwds == NULL) {
            goto exit;
        }
    }
    return_value = lone_kwds_impl(module, __clinic_kwds);

exit:
    /* Cleanup for kwds */
    Py_XDECREF(__clinic_kwds);

    return return_value;
}

PyDoc_STRVAR(kwds_with_pos_only__doc__,
"kwds_with_pos_only($module, a, b, /, **kwds)\n"
"--\n"
"\n");

#define KWDS_WITH_POS_ONLY_METHODDEF    \
    {"kwds_with_pos_only", _PyCFunction_CAST(kwds_with_pos_only), METH_FASTCALL|METH_KEYWORDS, kwds_with_pos_only__doc__},

static PyObject *
kwds_with_pos_only_impl(PyObject *module, PyObject *a, PyObject *b,
                        PyObject *kwds);

static PyObject *
kwds_with_pos_only(PyObject *module, PyObject *const *args, Py_ssize_t nargs, PyObject *kwnames)
{
    PyObject *return_value = NULL;
    PyObject *a;
    PyObject *b;
    PyObject *__clinic_kwds = NULL;

    if (!_PyArg_CheckPositional("kwds_with_pos_only", nargs, 2, 2)) {
        goto exit;
    }
    a = args[0];
    b = args[1];
    if (kwnames != NULL) {
        __clinic_kwds = _PyStack_AsDict(args + nargs, kwnames);
        if (__clinic_kwds == NULL) {
            goto exit;
        }
    }
    return_value = kwds_with_pos_only_impl(module, a, b, __clinic_kwds);

exit:
    /* Cleanup for kwds */
    Py_XDECREF(__clinic_kwds);

    return return_value;
}

PyDoc_STRVAR(kwds_with_optional_pos_only__doc__,
"kwds_with_optional_pos_only($module, a, b=None, /, **kwds)\n"
"--\n"
"\n");

#define KWDS_WITH_OPTIONAL_POS_ONLY_METHODDEF    \
    {"kwds_with_optional_pos_only", _PyCFunction_CAST(kwds_with_optional_pos_only), METH_FASTCALL|METH_KEYWORDS, kwds_with_optional_pos_only__doc__},

static PyObject *
kwds_with_optional_pos_only_impl(PyObject *module, PyObject *a, PyObject *b,
                                 PyObject *kwds);

static PyObject *
kwds_with_optional_pos_only(PyObject *module, PyObject *const *args, Py_ssize_t nargs, PyObject *kwnames)
{
    PyObject *return_value = NULL;
    PyObject *a;
    PyObject *b = Py_None;
    PyObject *__clinic_kwds = NULL;

    if (!_PyArg_CheckPositional("kwds_with_optional_pos_only", nargs, 1, 2)) {
        goto exit;
    }
    a = args[0];
    if (nargs < 2) {
        goto skip_optional;
    }
    b = args[1];
skip_optional:
    if (kwnames != NULL) {
        __clinic_kwds = _PyStack_AsDict(args + nargs, kwnames);
        if (__clinic_kwds == NULL) {
            goto exit;
        }
    }
    return_value = kwds_with_optional_pos_only_impl(module, a, b, __clinic_kwds);

exit:
    /* Cleanup for kwds */
    Py_XDECREF(__clinic_kwds);

    return return_value;
}

PyDoc_STRVAR(kwds_with_stararg__doc__,
"kwds_with_stararg($module, /, *args, **kwds)\n"
"--\n"
"\n");

#define KWDS_WITH_STARARG_METHODDEF    \
    {"kwds_with_stararg", _PyCFunction_CAST(kwds_with_stararg), METH_FASTCALL|METH_KEYWORDS, kwds_with_stararg__doc__},

static PyObject *
kwds_with_stararg_impl(PyObject *module, PyObject *args, PyObject *kwds);

static PyObject *
kwds_with_stararg(PyObject *module, PyObject *const *args, Py_ssize_t nargs, PyObject *kwnames)
{
    PyObject *return_value = NULL;
    PyObject *__clinic_args = NULL;
    PyObject *__clinic_kwds = NULL;

    __clinic_args = PyTuple_FromArray(args, nargs);
    if (__clinic_args == NULL) {
        goto exit;
    }
    if (kwnames != NULL) {
        __clinic_kwds = _PyStack_AsDict(args + nargs, kwnames);
        if (__clinic_kwds == NULL) {
            goto exit;
        }
    }
    return_value = kwds_with_stararg_impl(module, __clinic_args, __clinic_kwds);

exit:
    /* Cleanup for args */
    Py_XDECREF(__clinic_args);
    /* Cleanup for kwds */
    Py_XDECREF(__clinic_kwds);

    return return_value;
}

PyDoc_STRVAR(kwds_with_pos_only_and_stararg__doc__,
"kwds_with_pos_only_and_stararg($module, a, b, /, *args, **kwds)\n"
"--\n"
"\n");

#define KWDS_WITH_POS_ONLY_AND_STARARG_METHODDEF    \
    {"kwds_with_pos_only_and_stararg", _PyCFunction_CAST(kwds_with_pos_only_and_stararg), METH_FASTCALL|METH_KEYWORDS, kwds_with_pos_only_and_stararg__doc__},

static PyObject *
kwds_with_pos_only_and_stararg_impl(PyObject *module, PyObject *a,
                                    PyObject *b, PyObject *args,
                                    PyObject *kwds);

static PyObject *
kwds_with_pos_only_and_stararg(PyObject *module, PyObject *const *args, Py_ssize_t nargs, PyObject *kwnames)
{
    PyObject *return_value = NULL;
    PyObject *a;
    PyObject *b;
    PyObject *__clinic_args = NULL;
    PyObject *__clinic_kwds = NULL;

    if (!_PyArg_CheckPositional("kwds_with_pos_only_and_stararg", nargs, 2, PY_SSIZE_T_MAX)) {
        goto exit;
    }
    a = args[0];
    b = args[1];
    __clinic_args = PyTuple_FromArray(args + 2, nargs - 2);
    if (__clinic_args == NULL) {
        goto exit;
    }
    if (kwnames != NULL) {
        __clinic_kwds = _PyStack_AsDict(args + nargs, kwnames);
        if (__clinic_kwds == NULL) {
            goto exit;
        }
    }
    return_value = kwds_with_pos_only_and_stararg_impl(module, a, b, __clinic_args, __clinic_kwds);

exit:
    /* Cleanup for args */
    Py_XDECREF(__clinic_args);
    /* Cleanup for kwds */
    Py_XDECREF(__clinic_kwds);

    return return_value;
}
/*[clinic end generated code: output=fb7580c33464ee20 input=a9049054013a1b77]*/
