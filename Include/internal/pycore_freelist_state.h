#ifndef Py_INTERNAL_FREELIST_STATE_H
#define Py_INTERNAL_FREELIST_STATE_H
#ifdef __cplusplus
extern "C" {
#endif

#ifndef Py_BUILD_CORE
#  error "this header requires Py_BUILD_CORE define"
#endif

// The size-class freelists keep freed blocks of up to _Py_FREELIST_MAXSIZE
// bytes for reuse, on one list per multiple of _Py_FREELIST_GRAIN bytes and
// per kind of memory (see pycore_freelist.h).  By default each list keeps
// up to _Py_FREELIST_BYTES bytes.
#define _Py_FREELIST_GRAIN SIZEOF_VOID_P
#define _Py_FREELIST_MAXSIZE 512
#define _Py_FREELIST_NSIZES (_Py_FREELIST_MAXSIZE / _Py_FREELIST_GRAIN + 1)
#define _Py_FREELIST_BYTES 65536

// Blocks only go back to memory of the same kind.  The GC counts a block
// kept on a GC list as still allocated, so GC objects have their own lists.
// In the free-threaded build, objects with a pre-header too, as they live
// in their own mimalloc heap.
typedef enum {
    _Py_FREELIST_MEM,           // PyMem_Malloc()
    _Py_FREELIST_OBJECT,        // PyObject_Malloc()
    _Py_FREELIST_GC,            // PyObject_Malloc(), for a GC object
#ifdef Py_GIL_DISABLED
    _Py_FREELIST_GC_PRE,
#endif
    _Py_FREELIST_NKINDS
} _Py_freelist_kind;
#ifndef Py_GIL_DISABLED
#  define _Py_FREELIST_GC_PRE _Py_FREELIST_GC
#endif

// A generic freelist of either PyObjects or other data structures.
struct _Py_freelist {
    // Entries are linked together using the first word of the object.
    // For PyObjects, this overlaps with the `ob_refcnt` field or the `ob_tid`
    // field; for a size-class block, see _PyFreeList_LINK_OFFSET().
    void *freelist;

    // The number of items in the free list or -1 if the free list is disabled
    Py_ssize_t size;
};

struct _Py_freelists {
    struct _Py_freelist blocks[_Py_FREELIST_NKINDS][_Py_FREELIST_NSIZES];
};

#ifdef __cplusplus
}
#endif
#endif /* !Py_INTERNAL_FREELIST_STATE_H */
