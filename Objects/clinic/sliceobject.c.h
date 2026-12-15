/*[clinic input]
preserve
[clinic start generated code]*/

#include "pycore_modsupport.h"    // _PyArg_CheckPositional()

static PyObject *
slice_new_impl(PyTypeObject *type, PyObject *start, PyObject *stop,
               PyObject *step);

static PyObject *
slice_new_helper(PyTypeObject *type, PyObject *const *args,
    size_t nargsf, PyObject *kwnames, PyObject *kwargs,
    PyObject *argstuple)
{
    PyObject *return_value = NULL;
    Py_ssize_t nargs = PyVectorcall_NARGS(nargsf);
    PyObject *start;
    PyObject *stop = NULL;
    PyObject *step = NULL;

    if (kwargs || kwnames) {
        PyTypeObject *base_tp = &PySlice_Type;

        if ((type == base_tp || type->tp_init == base_tp->tp_init) &&
            !_PyArg_NoKeywords("slice", kwargs)) {
            goto exit;
        }
        if (!_PyArg_NoKwnames("slice", kwnames)) {
            goto exit;
        }
    }
    if (!_PyArg_CheckPositional("slice", nargs, 1, 3)) {
        goto exit;
    }
    start = args[0];
    if (nargs < 2) {
        goto skip_optional;
    }
    stop = args[1];
    if (nargs < 3) {
        goto skip_optional;
    }
    step = args[2];
skip_optional:
    return_value = slice_new_impl(type, start, stop, step);

exit:
    return return_value;
}

static PyObject *
slice_new(PyTypeObject *type, PyObject *args, PyObject *kwargs)
{
    return slice_new_helper(type, _PyTuple_CAST(args)->ob_item,
        PyTuple_GET_SIZE(args), NULL, kwargs, args);
}

static PyObject *
slice_vectorcall(PyObject *type, PyObject *const *args,
    size_t nargsf, PyObject *kwnames)
{
    assert(_PyType_CAST(type)->tp_new == slice_new);
    /* Make sure the type object is immutable: the generated
     * vectorcall doesn't deal e.g. with users reassigning __init__. */
    assert(PyType_HasFeature(_PyType_CAST(type), Py_TPFLAGS_IMMUTABLETYPE));
    return slice_new_helper(_PyType_CAST(type), args, nargsf,
        kwnames, NULL, NULL);
}
/*[clinic end generated code: output=5db186b081cf5d11 input=a9049054013a1b77]*/
