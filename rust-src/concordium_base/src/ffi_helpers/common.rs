use libc::size_t;
use std::ptr;

/// Free an array allocated with [`alloc_array_from_vec`].
///
/// # Safety
///
/// The array must be non-null and allocated as a boxed slice.
#[no_mangle]
unsafe extern "C" fn free_array_len(ptr: *mut u8, len: u64) {
    unsafe {
        drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
            ptr,
            len as usize,
        )));
    }
}

/// Allocated array together with the array length.
/// Must be freed with [`free_array_len`].
pub struct ArrayWithLength {
    /// Unique pointer to first byte in array.
    pub array: *mut u8,
    /// Length of the array.
    pub length: size_t,
}

/// Allocate an array by converting the given `Vec` into a boxed slice.
/// Must be freed with [`free_array_len`].
pub fn alloc_array_from_vec(bytes: Vec<u8>) -> ArrayWithLength {
    let pointer = Box::into_raw(bytes.into_boxed_slice());
    let length = pointer.len();
    let array = pointer.cast::<u8>();
    ArrayWithLength { array, length }
}
