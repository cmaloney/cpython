/*[clinic input]
preserve
[clinic start generated code]*/

#include "pycore_modsupport.h"    // _PyArg_CheckPositional()

PyDoc_STRVAR(atexit_register__doc__,
"register($module, func, /, *args, **kwargs)\n"
"--\n"
"\n"
"Register a function to be executed upon normal program termination\n"
"\n"
"    func - function to be called at exit\n"
"    args - optional arguments to pass to func\n"
"    kwargs - optional keyword arguments to pass to func\n"
"\n"
"    func is returned to facilitate usage as a decorator.");

#define ATEXIT_REGISTER_METHODDEF    \
    {"register", _PyCFunction_CAST(atexit_register), METH_FASTCALL|METH_KEYWORDS, atexit_register__doc__},

static PyObject *
atexit_register_impl(PyObject *module, PyObject *func, PyObject *args,
                     PyObject *kwargs);

static PyObject *
atexit_register(PyObject *module, PyObject *const *args, Py_ssize_t nargs, PyObject *kwnames)
{
    PyObject *return_value = NULL;
    PyObject *func;
    PyObject *__clinic_args = NULL;
    PyObject *__clinic_kwargs = NULL;

    if (!_PyArg_CheckPositional("register", nargs, 1, PY_SSIZE_T_MAX)) {
        goto exit;
    }
    func = args[0];
    __clinic_args = PyTuple_FromArray(args + 1, nargs - 1);
    if (__clinic_args == NULL) {
        goto exit;
    }
    if (kwnames != NULL) {
        __clinic_kwargs = _PyStack_AsDict(args + nargs, kwnames);
        if (__clinic_kwargs == NULL) {
            goto exit;
        }
    }
    return_value = atexit_register_impl(module, func, __clinic_args, __clinic_kwargs);

exit:
    /* Cleanup for args */
    Py_XDECREF(__clinic_args);
    /* Cleanup for kwargs */
    Py_XDECREF(__clinic_kwargs);

    return return_value;
}
/*[clinic end generated code: output=dc332837d6416665 input=a9049054013a1b77]*/
