#ifndef Py_INTERNAL_FREELIST_H
#define Py_INTERNAL_FREELIST_H
#ifdef __cplusplus
extern "C" {
#endif

#ifndef Py_BUILD_CORE
#  error "this header requires Py_BUILD_CORE define"
#endif

#include "pycore_freelist_state.h"      // struct _Py_freelists
#include "pycore_interp_structs.h"      // PyInterpreterState
#include "pycore_pyatomic_ft_wrappers.h" // FT_ATOMIC_STORE_PTR_RELAXED()
#include "pycore_pystate.h"             // _PyThreadState_GET
#include "pycore_stats.h"               // OBJECT_STAT_INC

static inline struct _Py_freelists *
_Py_freelists_GET(void)
{
#ifdef Py_DEBUG
    _Py_AssertHoldsTstate();
#endif

#ifdef Py_GIL_DISABLED
    PyThreadState *tstate = _PyThreadState_GET();
    return &((_PyThreadStateImpl*)tstate)->freelists;
#else
    PyInterpreterState *interp = _PyInterpreterState_GET();
    return &interp->object_state.freelists;
#endif
}

// Pushes `op` to the freelist, calls `freefunc` if the freelist is full
#define _Py_FREELIST_FREE(NAME, op, freefunc) \
    _PyFreeList_Free(&_Py_freelists_GET()->NAME, _PyObject_CAST(op), \
                     Py_ ## NAME ## _MAXFREELIST, freefunc)
// Pushes `op` to the freelist, returns 1 if successful, 0 if the freelist is full
#define _Py_FREELIST_PUSH(NAME, op, limit) \
    _PyFreeList_Push(&_Py_freelists_GET()->NAME, _PyObject_CAST(op), limit)

// Pops a PyObject from the freelist, returns NULL if the freelist is empty.
#define _Py_FREELIST_POP(TYPE, NAME) \
    _Py_CAST(TYPE*, _PyFreeList_Pop(&_Py_freelists_GET()->NAME))

// Pops a non-PyObject data structure from the freelist, returns NULL if the
// freelist is empty.
#define _Py_FREELIST_POP_MEM(NAME) \
    _PyFreeList_PopMem(&_Py_freelists_GET()->NAME)

#define _Py_FREELIST_SIZE(NAME) (int)((_Py_freelists_GET()->NAME).size)

static inline int
_PyFreeList_Push(struct _Py_freelist *fl, void *obj, Py_ssize_t maxsize)
{
    // fl->size is -1 once the list is disabled, which fails this compare.
    if ((size_t)fl->size < (size_t)maxsize) {
        FT_ATOMIC_STORE_PTR_RELAXED(*(void **)obj, fl->freelist);
        fl->freelist = obj;
        fl->size++;
        OBJECT_STAT_INC(to_freelist);
        return 1;
    }
    return 0;
}

static inline void
_PyFreeList_Free(struct _Py_freelist *fl, void *obj, Py_ssize_t maxsize,
                 freefunc dofree)
{
    if (!_PyFreeList_Push(fl, obj, maxsize)) {
        dofree(obj);
    }
}

static inline void *
_PyFreeList_PopNoStats(struct _Py_freelist *fl)
{
    void *obj = fl->freelist;
    if (obj != NULL) {
        assert(fl->size > 0);
        fl->freelist = *(void **)obj;
        fl->size--;
    }
    return obj;
}

static inline PyObject *
_PyFreeList_Pop(struct _Py_freelist *fl)
{
    PyObject *op = _PyFreeList_PopNoStats(fl);
    if (op != NULL) {
        OBJECT_STAT_INC(from_freelist);
        _Py_NewReference(op);
    }
    return op;
}

static inline void *
_PyFreeList_PopMem(struct _Py_freelist *fl)
{
    void *op = _PyFreeList_PopNoStats(fl);
    if (op != NULL) {
        OBJECT_STAT_INC(from_freelist);
    }
    return op;
}

// Size-class freelists (see pycore_freelist_state.h).  List `index` of a
// kind holds blocks of at least index * _Py_FREELIST_GRAIN bytes: a freed
// block goes on the list of its size rounded down, and an allocation takes
// from the list of its size rounded up.  Object sizes are multiples of the
// grain, so each object size has its own list.  A block is linked through
// the first word of its object, as the other freelists link objects: in the
// free-threaded build, that is past the pre-header of _Py_FREELIST_GC_PRE
// blocks.  Debug builds with the GIL use the second word if the first is a
// reference count, so that a Py_DECREF() of a kept object is caught.
#ifdef Py_GIL_DISABLED
#  define _PyFreeList_LINK_OFFSET(kind) \
    ((kind) == _Py_FREELIST_GC_PRE ? 2 * sizeof(PyObject *) : 0)
#elif defined(Py_DEBUG)
#  define _PyFreeList_LINK_OFFSET(kind) \
    ((kind) == _Py_FREELIST_OBJECT ? sizeof(void *) : 0)
#else
#  define _PyFreeList_LINK_OFFSET(kind) 0
#endif

// The number of blocks each list keeps: the one place to tune them.  All
// zero turns the lists off (see freelists_update_unlocked() in obmalloc.c).
extern Py_ssize_t _Py_freelist_limits[_Py_FREELIST_NSIZES];

// The list to allocate `size` bytes from; _Py_FREELIST_NSIZES or more if
// `size` is too big to keep.
static inline size_t
_PyFreeList_Index(size_t size)
{
    return (size + _Py_FREELIST_GRAIN - 1) / _Py_FREELIST_GRAIN;
}

#ifdef Py_DEBUG
// Debug builds mark kept blocks as freed and reused blocks as new, so that
// use of a freed object is caught (obmalloc.c).
#  define _Py_FREELIST_CHECKED
extern void _PyFreeList_CheckBlock(_Py_freelist_kind kind, void *block,
                                   size_t index, int reuse);
#endif

// Marks a block that is kept as freed, or one that is reused as new, in the
// builds that check for use of freed objects.
static inline void
_PyFreeList_Mark(_Py_freelist_kind kind, void *block, size_t index, int reuse)
{
#ifdef _Py_FREELIST_CHECKED
    _PyFreeList_CheckBlock(kind, block, index, reuse);
#endif
}

// Pops a block from list `index` of `kind`, or returns NULL.
static inline void *
_PyFreeList_PopBlock(_Py_freelist_kind kind, size_t index)
{
    assert(index < _Py_FREELIST_NSIZES);
    char *p = _PyFreeList_PopMem(&_Py_freelists_GET()->blocks[kind][index]);
    if (p == NULL) {
        return NULL;
    }
    p -= _PyFreeList_LINK_OFFSET(kind);
    _PyFreeList_Mark(kind, p, index, 1);
    return p;
}

// Pushes a block of at least `size` bytes, returns 1 if it was kept.
static inline int
_PyFreeList_PushBlock(_Py_freelist_kind kind, void *block, size_t size)
{
    size_t index = size / _Py_FREELIST_GRAIN;
    if (index >= _Py_FREELIST_NSIZES) {
        return 0;
    }
    if (!_PyFreeList_Push(&_Py_freelists_GET()->blocks[kind][index],
                          (char *)block + _PyFreeList_LINK_OFFSET(kind),
                          _Py_atomic_load_ssize_relaxed(&_Py_freelist_limits[index]))) {
        return 0;
    }
    _PyFreeList_Mark(kind, block, index, 0);
    return 1;
}

// PyMem_Malloc() (kind _Py_FREELIST_MEM) or PyObject_Malloc() (kind
// _Py_FREELIST_OBJECT) and the matching free, through the freelists.
static inline void *
_PyFreeList_Malloc(_Py_freelist_kind kind, size_t size)
{
    assert(kind == _Py_FREELIST_MEM || kind == _Py_FREELIST_OBJECT);
    size_t index = _PyFreeList_Index(size);
    if (index < _Py_FREELIST_NSIZES) {
        void *block = _PyFreeList_PopBlock(kind, index);
        if (block != NULL) {
            return block;
        }
    }
    return kind == _Py_FREELIST_MEM ? PyMem_Malloc(size) : PyObject_Malloc(size);
}

// `size` may be less than the size the block was allocated with, not more.
static inline void
_PyFreeList_FreeBlock(_Py_freelist_kind kind, void *block, size_t size)
{
    assert(kind == _Py_FREELIST_MEM || kind == _Py_FREELIST_OBJECT);
    if (!_PyFreeList_PushBlock(kind, block, size)) {
        if (kind == _Py_FREELIST_MEM) {
            PyMem_Free(block);
        }
        else {
            PyObject_Free(block);
        }
    }
}

extern void _PyObject_ClearFreeLists(struct _Py_freelists *freelists, int is_finalization);

#ifdef __cplusplus
}
#endif
#endif /* !Py_INTERNAL_FREELIST_H */
