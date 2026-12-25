//! Test only: how many times this thread's SQLite waited for the disk, and an
//! optional artificial price of every such wait.
//!
//! The number of waits belongs to our code, their length to the machine. A test
//! that counts them finds a slow start on a fast disk as well.
use rusqlite::ffi;
use std::{
    cell::Cell,
    collections::HashMap,
    ffi::c_int,
    sync::{Mutex, Once, OnceLock},
    time::Duration,
};

thread_local! {
    static WAITS: Cell<usize> = const { Cell::new(0) };
    static DELAY: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

/// The original method table with `xSync` replaced; SQLite sees only `methods`.
#[repr(C)]
struct Metered {
    methods: ffi::sqlite3_io_methods,
    sync: unsafe extern "C" fn(*mut ffi::sqlite3_file, c_int) -> c_int,
}

type Open = unsafe extern "C" fn(
    *mut ffi::sqlite3_vfs,
    *const std::ffi::c_char,
    *mut ffi::sqlite3_file,
    c_int,
    *mut c_int,
) -> c_int;
static OPEN: OnceLock<Open> = OnceLock::new();
/// One table per original table (Unix has several), kept for the whole process.
static TABLES: Mutex<Option<HashMap<usize, usize>>> = Mutex::new(None);

unsafe extern "C" fn sync(file: *mut ffi::sqlite3_file, flags: c_int) -> c_int {
    WAITS.with(|waits| waits.set(waits.get() + 1));
    std::thread::sleep(DELAY.with(Cell::get));
    // Installed by `open` below, so this table is always a `Metered`.
    let table = (*file).pMethods.cast::<Metered>();
    ((*table).sync)(file, flags)
}

unsafe extern "C" fn open(
    vfs: *mut ffi::sqlite3_vfs,
    name: *const std::ffi::c_char,
    file: *mut ffi::sqlite3_file,
    flags: c_int,
    out: *mut c_int,
) -> c_int {
    let code = OPEN.get().unwrap()(vfs, name, file, flags, out);
    let original = (*file).pMethods;
    if code == ffi::SQLITE_OK && !original.is_null() {
        let mut tables = TABLES.lock().unwrap();
        let table = *tables
            .get_or_insert_with(HashMap::new)
            .entry(original as usize)
            .or_insert_with(|| {
                let mut methods = *original;
                let real = methods.xSync.unwrap();
                methods.xSync = Some(sync);
                Box::into_raw(Box::new(Metered { methods, sync: real })) as usize
            });
        (*file).pMethods = table as *const ffi::sqlite3_io_methods;
    }
    code
}

/// Connections opened from now on are counted; earlier ones stay as they were.
fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| unsafe {
        ffi::sqlite3_initialize();
        let mut vfs = *ffi::sqlite3_vfs_find(std::ptr::null());
        let _ = OPEN.set(vfs.xOpen.unwrap());
        vfs.xOpen = Some(open);
        vfs.zName = c"me55-disk-meter".as_ptr();
        vfs.pNext = std::ptr::null_mut();
        let vfs = Box::into_raw(Box::new(vfs));
        assert_eq!(ffi::sqlite3_vfs_register(vfs, 1), ffi::SQLITE_OK);
    });
}

/// Counts from zero on the current thread; every wait also lasts `delay` longer.
pub(crate) fn start(delay: Duration) {
    install();
    WAITS.with(|waits| waits.set(0));
    DELAY.with(|value| value.set(delay));
}

/// Waits since `start`; the artificial delay ends here.
pub(crate) fn stop() -> usize {
    DELAY.with(|value| value.set(Duration::ZERO));
    WAITS.with(Cell::get)
}
