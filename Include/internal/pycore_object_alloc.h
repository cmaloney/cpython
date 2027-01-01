#ifndef Py_INTERNAL_OBJECT_ALLOC_H
#define Py_INTERNAL_OBJECT_ALLOC_H

#include "pycore_freelist.h"    // _PyFreeList_PopBlock()
#include "pycore_object.h"      // _PyType_HasFeature()
#include "pycore_pystate.h"     // _PyThreadState_GET()
#include "pycore_tstate.h"      // _PyThreadStateImpl

#ifdef __cplusplus
extern "C" {
#endif

#ifndef Py_BUILD_CORE
#  error "this header requires Py_BUILD_CORE define"
#endif

#ifdef Py_GIL_DISABLED
static inline mi_heap_t *
_PyObject_GetAllocationHeap(_PyThreadStateImpl *tstate, PyTypeObject *tp)
{
    struct _mimalloc_thread_state *m = &tstate->mimalloc;
    if (_PyType_HasFeature(tp, Py_TPFLAGS_PREHEADER)) {
        return &m->heaps[_Py_MIMALLOC_HEAP_GC_PRE];
    }
    else if (_PyType_IS_GC(tp)) {
        return &m->heaps[_Py_MIMALLOC_HEAP_GC];
    }
    else {
        return &m->heaps[_Py_MIMALLOC_HEAP_OBJECT];
    }
}
#endif

// Sets the heap used for PyObject_Malloc(), PyObject_Realloc(), etc. calls in
// Py_GIL_DISABLED builds. We use different heaps depending on if the object
// supports GC and if it has a pre-header. We smuggle the choice of heap
// through the _mimalloc_thread_state. In the default build, this simply
// calls PyObject_Malloc().
static inline void *
_PyObject_MallocWithType(PyTypeObject *tp, size_t size)
{
#ifdef Py_GIL_DISABLED
    _PyThreadStateImpl *tstate = (_PyThreadStateImpl *)_PyThreadState_GET();
    struct _mimalloc_thread_state *m = &tstate->mimalloc;
    m->current_object_heap = _PyObject_GetAllocationHeap(tstate, tp);
#endif
    void *mem = PyObject_Malloc(size);
#ifdef Py_GIL_DISABLED
    m->current_object_heap = &m->heaps[_Py_MIMALLOC_HEAP_OBJECT];
#endif
    return mem;
}

static inline void *
_PyObject_ReallocWithType(PyTypeObject *tp, void *ptr, size_t size)
{
#ifdef Py_GIL_DISABLED
    _PyThreadStateImpl *tstate = (_PyThreadStateImpl *)_PyThreadState_GET();
    struct _mimalloc_thread_state *m = &tstate->mimalloc;
    m->current_object_heap = _PyObject_GetAllocationHeap(tstate, tp);
#endif
    void *mem = PyObject_Realloc(ptr, size);
#ifdef Py_GIL_DISABLED
    m->current_object_heap = &m->heaps[_Py_MIMALLOC_HEAP_OBJECT];
#endif
    return mem;
}

// The freelist kind of `tp`'s objects: the heap they come from.
static inline _Py_freelist_kind
_PyFreeList_KindOf(PyTypeObject *tp)
{
#ifdef Py_GIL_DISABLED
    if (_PyType_HasFeature(tp, Py_TPFLAGS_PREHEADER)) {
        return _Py_FREELIST_GC_PRE;
    }
#endif
    return _PyType_IS_GC(tp) ? _Py_FREELIST_GC : _Py_FREELIST_OBJECT;
}

// Allocates `size` bytes (pre-header included) for an object of `tp`,
// reusing a freed block if there is one; *reused tells which.
static inline void *
_PyObject_AllocWithType(PyTypeObject *tp, size_t size, int *reused)
{
    size_t index = _PyFreeList_Index(size);
    *reused = 0;
    if (index < _Py_FREELIST_NSIZES) {
        void *mem = _PyFreeList_PopBlock(_PyFreeList_KindOf(tp), index);
        if (mem != NULL) {
            *reused = 1;
            return mem;
        }
    }
    return _PyObject_MallocWithType(tp, size);
}

// The GC counts a block kept on the freelists as still allocated, so a
// reused block only needs its GC header cleared.
static inline void
_PyObject_GC_LinkBlock(PyObject *op, int reused)
{
    if (!reused) {
        _PyObject_GC_Link(op);
        return;
    }
#ifndef Py_GIL_DISABLED
    _Py_AS_GC(op)->_gc_next = 0;
    _Py_AS_GC(op)->_gc_prev = 0;
#endif
}

// Frees the block of an untracked GC object, given its start, and counts it.
extern void _PyObject_GC_FreeBlock(void *mem);

// PyObject_GC_Del() for an untracked object.  Keeps its block on the
// freelists if there is room and its size can be told from the object.
// The GC still counts a kept block as allocated.
static inline void
_PyObject_GC_DelUntracked(PyObject *op)
{
    assert(!_PyObject_GC_IS_TRACKED(op));
    PyTypeObject *tp = Py_TYPE(op);
    size_t presize = _PyType_PreHeaderSize(tp);
    size_t size = (size_t)tp->tp_basicsize;
    if (tp->tp_flags & _Py_TPFLAGS_EXTRA_DATA) {
        size = 0;  // unknown, and may be much more than tp_basicsize
    }
    else if (tp->tp_itemsize == 0) {
        if (tp->tp_flags & Py_TPFLAGS_INLINE_VALUES) {
            // The object's own capacity is at most its type's when it
            // was allocated.
            size_t cap = ((uint8_t *)op)[size];  // PyDictValues.capacity
            size += _Py_SIZE_ROUND_UP(cap, sizeof(PyObject *))
                    + (cap + 1) * sizeof(PyObject *);
        }
    }
    else if (PyType_FastSubclass(tp, Py_TPFLAGS_TUPLE_SUBCLASS)) {
        // At most the number of items allocated.
        size = _PyObject_VAR_SIZE(tp, Py_SIZE(op));
    }
    else {
        size = 0;  // unknown
    }
    char *mem = (char *)op - presize;
    if (size == 0
        || !_PyFreeList_PushBlock(_PyFreeList_KindOf(tp), mem, presize + size))
    {
        _PyObject_GC_FreeBlock(mem);
    }
}

// Faster PyObject_GC_New(), PyObject_GC_NewVar() and PyObject_GC_Del() for
// a static type with no pre-header but the GC's, given the size of its
// objects without it.
#ifdef Py_GIL_DISABLED
#  define _PyObject_GC_PRESIZE 0
#else
#  define _PyObject_GC_PRESIZE sizeof(PyGC_Head)
#endif

static inline PyObject *
_PyObject_GC_NewFixed(PyTypeObject *tp, size_t size)
{
    assert(_PyType_PreHeaderSize(tp) == _PyObject_GC_PRESIZE);
    size_t index = _PyFreeList_Index(_PyObject_GC_PRESIZE + size);
    char *mem = NULL;
    if (index < _Py_FREELIST_NSIZES) {
        mem = _PyFreeList_PopBlock(_Py_FREELIST_GC, index);
    }
    if (mem == NULL) {
        return _PyObject_GC_New(tp);
    }
    PyObject *op = (PyObject *)(mem + _PyObject_GC_PRESIZE);
    _PyObject_GC_LinkBlock(op, 1);
    _PyObject_InitStatic(op, tp);
    return op;
}

// `header` and `itemsize` are the type's, as constants.
static inline PyVarObject *
_PyObject_GC_NewVarFixed(PyTypeObject *tp, size_t header, size_t itemsize,
                         Py_ssize_t nitems)
{
    assert(_PyType_PreHeaderSize(tp) == _PyObject_GC_PRESIZE);
    assert(header == (size_t)tp->tp_basicsize && itemsize == (size_t)tp->tp_itemsize);
    // One unsigned compare rejects negative counts, overflow and big objects.
    if ((size_t)nitems <= (_Py_FREELIST_MAXSIZE - _PyObject_GC_PRESIZE - header) / itemsize) {
        size_t size = _PyObject_GC_PRESIZE + header + (size_t)nitems * itemsize;
        char *mem = _PyFreeList_PopBlock(_Py_FREELIST_GC, _PyFreeList_Index(size));
        if (mem != NULL) {
            PyVarObject *op = (PyVarObject *)(mem + _PyObject_GC_PRESIZE);
            _PyObject_GC_LinkBlock((PyObject *)op, 1);
            _PyObject_InitStatic((PyObject *)op, tp);
            Py_SET_SIZE(op, nitems);
            return op;
        }
    }
    return _PyObject_GC_NewVar(tp, nitems);
}

static inline void
_PyObject_GC_DelFixed(PyObject *op, size_t size)
{
    assert(_PyType_PreHeaderSize(Py_TYPE(op)) == _PyObject_GC_PRESIZE);
    assert(!_PyObject_GC_IS_TRACKED(op));
    char *mem = (char *)op - _PyObject_GC_PRESIZE;
    if (!_PyFreeList_PushBlock(_Py_FREELIST_GC, mem, _PyObject_GC_PRESIZE + size)) {
        _PyObject_GC_FreeBlock(mem);
    }
}

#ifdef __cplusplus
}
#endif
#endif  // !Py_INTERNAL_OBJECT_ALLOC_H
