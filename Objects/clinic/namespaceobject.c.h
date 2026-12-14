/*[clinic input]
preserve
[clinic start generated code]*/

#include "pycore_modsupport.h"    // _PyArg_NoPositionalStack()

PyDoc_STRVAR(namespace___replace____doc__,
"__replace__($self, /, **changes)\n"
"--\n"
"\n"
"Return a copy with the specified attributes replaced.");

#define NAMESPACE___REPLACE___METHODDEF    \
    {"__replace__", _PyCFunction_CAST(namespace___replace__), METH_FASTCALL|METH_KEYWORDS, namespace___replace____doc__},

static PyObject *
namespace___replace___impl(_PyNamespaceObject *self, PyObject *changes);

static PyObject *
namespace___replace__(PyObject *self, PyObject *const *args, Py_ssize_t nargs, PyObject *kwnames)
{
    PyObject *return_value = NULL;
    PyObject *changes = NULL;

    if (!_PyArg_NoPositionalStack("__replace__", nargs)) {
        goto exit;
    }
    if (kwnames != NULL) {
        changes = _PyStack_AsDict(args + nargs, kwnames);
        if (changes == NULL) {
            goto exit;
        }
    }
    return_value = namespace___replace___impl((_PyNamespaceObject *)self, changes);

exit:
    /* Cleanup for changes */
    Py_XDECREF(changes);

    return return_value;
}
/*[clinic end generated code: output=4d4ffa6993f50030 input=a9049054013a1b77]*/
