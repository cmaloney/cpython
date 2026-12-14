#ifndef Py_INTERNAL_PYERRORS_H
#define Py_INTERNAL_PYERRORS_H
#ifdef __cplusplus
extern "C" {
#endif

#ifndef Py_BUILD_CORE
#  error "this header requires Py_BUILD_CORE define"
#endif


/* Error handling definitions */

PyAPI_FUNC(_PyErr_StackItem*) _PyErr_GetTopmostException(PyThreadState *tstate);
PyAPI_FUNC(PyObject*) _PyErr_GetHandledException(PyThreadState *);
extern void _PyErr_SetHandledException(PyThreadState *, PyObject *);
extern void _PyErr_GetExcInfo(PyThreadState *, PyObject **, PyObject **, PyObject **);

// Export for '_testinternalcapi' shared extension
PyAPI_FUNC(void) _PyErr_SetKeyError(PyObject *);


// Like PyErr_Format(), but saves current exception as __context__ and
// __cause__.
// Export for '_sqlite3' shared extension.
PyAPI_FUNC(PyObject*) _PyErr_FormatFromCause(
    PyObject *exception,
    const char *format,   /* ASCII-encoded string  */
    ...
    );

// Export for 'pyexpat' shared extension.
PyAPI_FUNC(int) _PyException_AddNote(
     PyObject *exc,
     PyObject *note);

extern int _PyErr_CheckSignals(void);

/* Support for adding program text to SyntaxErrors */

// Export for test_peg_generator
PyAPI_FUNC(PyObject*) _PyErr_ProgramDecodedTextObject(
    PyObject *filename,
    int lineno,
    const char* encoding);

extern PyObject* _PyUnicodeTranslateError_Create(
    PyObject *object,
    Py_ssize_t start,
    Py_ssize_t end,
    const char *reason          /* UTF-8 encoded string */
    );

extern void _Py_NO_RETURN _Py_FatalErrorFormat(
    const char *func,
    const char *format,
    ...);

extern PyObject* _PyErr_SetImportErrorWithNameFrom(
        PyObject *,
        PyObject *,
        PyObject *,
        PyObject *);
extern int _PyErr_SetModuleNotFoundError(PyObject *name);


/* runtime lifecycle */

extern PyStatus _PyErr_InitTypes(PyInterpreterState *);
extern void _PyErr_FiniTypes(PyInterpreterState *);


/* Pending exceptions.

   Inside the interpreter, "raise Cls" may record a pending exception
   instead of calling Cls(): an object that stands for the instance until
   something needs the instance itself. A pending exception may sit where
   an exception instance would (tstate->current_exception, a handled
   exception in tstate->exc_info, the value stack of the frame that handles
   it), but never leaves the interpreter: everything that hands the
   exception to other code materializes it first. */

typedef struct {
    PyObject_HEAD
    PyObject *type;          // The exception class.
    PyObject *value;         // What to make the instance from, or NULL.
    int value_is_arg;        // value is the only argument, even a tuple.
    // AttributeError only: its name and obj attributes, or NULL. With
    // attr_type, the message "'<attr_type name>' object has no attribute
    // '<attr_name>'" is made too (value is NULL).
    PyObject *attr_name;
    PyObject *attr_obj;
    PyObject *attr_type;
    PyObject *context;       // The handled exception when raised, or NULL.
    PyObject *traceback;     // Traceback entries made so far, or NULL.
    // The frame whose traceback entry is still owed, and its instruction.
    // Always the outermost frame the exception has reached, still running.
    struct _PyInterpreterFrame *frame;
    int lasti;
    PyObject *materialized;  // The instance, once made.
} _PyPendingException;

// Exported for _PyErr_Occurred() in internal extension modules.
PyAPI_DATA(PyTypeObject) _PyPendingException_Type;

#define _PyPendingException_Check(op) Py_IS_TYPE((op), &_PyPendingException_Type)

// The class of an exception instance or a pending exception.
static inline PyObject *
_PyErr_ExceptionType(PyObject *exc)
{
    if (_PyPendingException_Check(exc)) {
        return ((_PyPendingException *)exc)->type;
    }
    return (PyObject *)Py_TYPE(exc);
}

// These are exported for the copy of the interpreter in _testinternalcapi.

// Can "raise cls" defer calling cls()? Only if making the instance runs
// nothing but CPython's own exception constructors.
PyAPI_FUNC(int) _PyErr_CanDefer(PyObject *cls);
// Set a pending exception of class cls as the current exception.
// Returns -1 with an exception set on failure.
PyAPI_FUNC(int) _PyErr_SetPending(PyThreadState *tstate, PyObject *cls);
// The same, for the instance _PyErr_SetObject(cls, value) would make
// (value_is_arg: the instance cls(value), even for a tuple).
extern int _PyErr_SetPendingValue(PyThreadState *tstate, PyObject *cls,
                                  PyObject *value, int value_is_arg);
// Return a new reference to the instance a pending exception stands for,
// making it on first use; any other object is returned with a new
// reference. Never fails: if making it fails, the error is used instead.
PyAPI_FUNC(PyObject *) _PyErr_Materialize(PyThreadState *tstate, PyObject *exc);
// Set AttributeError "'<type>' object has no attribute '<name>'" with its
// name and obj attributes, as PyErr_Format() and
// _PyObject_SetAttributeErrorContext() would.
extern void _PyErr_SetNoAttribute(PyThreadState *tstate, PyObject *obj,
                                  PyObject *name);
// Replace a pending current exception by its instance.
PyAPI_FUNC(void) _PyErr_MaterializeCurrent(PyThreadState *tstate);
// The current exception as is, pending or not; clears it.
static inline PyObject *
_PyErr_GetRaisedExceptionMaybePending(PyThreadState *tstate)
{
    PyObject *exc = tstate->current_exception;
    tstate->current_exception = NULL;
    return exc;
}
// The frame is leaving or handling the exception: record the frame whose
// traceback entry is owed (instead of making a frame object and a traceback
// entry now).
PyAPI_FUNC(void) _PyErr_PendingRaisedIn(PyThreadState *tstate,
                                   struct _PyInterpreterFrame *frame);
// The frame is about to exit: make the traceback entry it owes, if any.
PyAPI_FUNC(void) _PyErr_PendingFrameExit(PyThreadState *tstate,
                                    struct _PyInterpreterFrame *frame);


/* other API */

static inline PyObject* _PyErr_Occurred(PyThreadState *tstate)
{
    assert(tstate != NULL);
    if (tstate->current_exception == NULL) {
        return NULL;
    }
    return _PyErr_ExceptionType(tstate->current_exception);
}

static inline void _PyErr_ClearExcState(_PyErr_StackItem *exc_state)
{
    Py_CLEAR(exc_state->exc_value);
}

extern PyObject* _PyErr_StackItemToExcInfoTuple(
    _PyErr_StackItem *err_info);

extern void _PyErr_Fetch(
    PyThreadState *tstate,
    PyObject **type,
    PyObject **value,
    PyObject **traceback);

PyAPI_FUNC(PyObject*) _PyErr_GetRaisedException(PyThreadState *tstate);

PyAPI_FUNC(int) _PyErr_ExceptionMatches(
    PyThreadState *tstate,
    PyObject *exc);

PyAPI_FUNC(void) _PyErr_SetRaisedException(PyThreadState *tstate, PyObject *exc);

extern void _PyErr_Restore(
    PyThreadState *tstate,
    PyObject *type,
    PyObject *value,
    PyObject *traceback);

PyAPI_FUNC(void) _PyErr_SetObject(
    PyThreadState *tstate,
    PyObject *type,
    PyObject *value);

extern void _PyErr_ChainStackItem(void);
extern void _PyErr_ChainExceptions1Tstate(PyThreadState *, PyObject *);

PyAPI_FUNC(void) _PyErr_Clear(PyThreadState *tstate);

extern void _PyErr_SetNone(PyThreadState *tstate, PyObject *exception);

extern PyObject* _PyErr_NoMemory(PyThreadState *tstate);

// Export for test_peg_generator
PyAPI_FUNC(int) _PyErr_EmitSyntaxWarning(PyObject *msg, PyObject *filename,
                                         int lineno, int col_offset,
                                         int end_lineno, int end_col_offset,
                                         PyObject *module);
extern void _PyErr_RaiseSyntaxError(PyObject *msg, PyObject *filename, int lineno, int col_offset,
                                    int end_lineno, int end_col_offset);

PyAPI_FUNC(void) _PyErr_SetString(
    PyThreadState *tstate,
    PyObject *exception,
    const char *string);

/*
 * Set an exception with the error message decoded from the current locale
 * encoding (LC_CTYPE).
 *
 * Exceptions occurring in decoding take priority over the desired exception.
 *
 * Exported for '_ctypes' shared extensions.
 */
PyAPI_FUNC(void) _PyErr_SetLocaleString(
    PyObject *exception,
    const char *string);

PyAPI_FUNC(PyObject*) _PyErr_Format(
    PyThreadState *tstate,
    PyObject *exception,
    const char *format,
    ...);

PyAPI_FUNC(PyObject*) _PyErr_FormatV(
    PyThreadState *tstate,
    PyObject *exception,
    const char *format,
    va_list vargs);

extern void _PyErr_NormalizeException(
    PyThreadState *tstate,
    PyObject **exc,
    PyObject **val,
    PyObject **tb);

extern PyObject* _PyErr_FormatFromCauseTstate(
    PyThreadState *tstate,
    PyObject *exception,
    const char *format,
    ...);

// Exported for external JIT support
PyAPI_FUNC(PyObject *) _PyExc_CreateExceptionGroup(
    const char *msg,
    PyObject *excs);

extern PyObject* _PyExc_PrepReraiseStar(
    PyObject *orig,
    PyObject *excs);

extern int _PyErr_CheckSignalsTstate(PyThreadState *tstate);

extern void _Py_DumpExtensionModules(int fd, PyInterpreterState *interp);
// Exported for external JIT support
PyAPI_FUNC(PyObject *) _Py_CalculateSuggestions(PyObject *dir, PyObject *name);

// Export for '_testinternalcapi' shared extension
PyAPI_FUNC(Py_ssize_t) _Py_UTF8_Edit_Cost(PyObject *str_a, PyObject *str_b,
                                          Py_ssize_t max_cost);

// Export for '_json' shared extension
PyAPI_FUNC(void) _PyErr_FormatNote(const char *format, ...);

/* Context manipulation (PEP 3134) */

Py_DEPRECATED(3.12) extern void _PyErr_ChainExceptions(PyObject *, PyObject *, PyObject *);

// implementation detail for the codeop module.
// Exported for test.test_peg_generator.test_c_parser
PyAPI_DATA(PyTypeObject) _PyExc_IncompleteInputError;
#define PyExc_IncompleteInputError ((PyObject *)(&_PyExc_IncompleteInputError))

extern int _PyUnicodeError_GetParams(
    PyObject *self,
    PyObject **obj,
    Py_ssize_t *objlen,
    Py_ssize_t *start,
    Py_ssize_t *end,
    Py_ssize_t *slen,
    int as_bytes);

#ifdef __cplusplus
}
#endif
#endif /* !Py_INTERNAL_PYERRORS_H */
