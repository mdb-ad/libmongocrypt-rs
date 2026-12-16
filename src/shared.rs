//! `mongo_crypt-v1.h` adapter. One native library object per process, one
//! query analyzer and status per command. No global lock during analysis.
use crate::Result;
use libloading::Library;
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    path::{Path, PathBuf},
    sync::Mutex,
};

type Handle = *mut c_void;
type Analyze =
    unsafe extern "C" fn(Handle, *const u8, *const c_char, u32, *mut u32, Handle) -> *mut u8;

// Keep signatures and symbol names together. The table never escapes the
// lifetime of the owning Library, retained by the process slot below.
macro_rules! vtable {
    ($($name:ident: $signature:ty),+ $(,)?)=>{
        #[derive(Clone,Copy)]
        struct Api { $($name:$signature),+ }
        impl Api {
            unsafe fn resolve(lib:&Library)->Result<Self>{
                Ok(Self { $($name: *unsafe {lib.get::<$signature>(concat!("mongo_crypt_v1_",stringify!($name),"\0").as_bytes())}
                    .map_err(|_|"missing required mongo_crypt_v1 symbol")?),+ })
            }
        }
    }
}
vtable! {
    status_create:unsafe extern "C" fn()->Handle,
    status_destroy:unsafe extern "C" fn(Handle),
    status_get_error:unsafe extern "C" fn(Handle)->c_int,
    status_get_explanation:unsafe extern "C" fn(Handle)->*const c_char,
    status_get_code:unsafe extern "C" fn(Handle)->c_int,
    lib_create:unsafe extern "C" fn(Handle)->Handle,
    lib_destroy:unsafe extern "C" fn(Handle,Handle)->c_int,
    query_analyzer_create:unsafe extern "C" fn(Handle,Handle)->Handle,
    query_analyzer_destroy:unsafe extern "C" fn(Handle),
    analyze_query:Analyze,
    bson_free:unsafe extern "C" fn(*mut u8),
    get_version:unsafe extern "C" fn()->u64,
    get_version_str:unsafe extern "C" fn()->*const c_char,
}

struct Instance {
    _library: Library,
    api: Api,
    lib: Handle,
}
// SAFETY: mongo_crypt_v1_lib supports concurrent access except destruction.
// Only the last Analyzer destroys it, under SLOT. No QA or status is shared.
unsafe impl Send for Instance {}
unsafe impl Sync for Instance {}

static SLOT: Mutex<Option<std::sync::Arc<Instance>>> = Mutex::new(None);

#[derive(Clone)]
pub(crate) struct Analyzer(Option<std::sync::Arc<Instance>>);

impl Drop for Analyzer {
    fn drop(&mut self) {
        // Release this reference *under* the lock so concurrent last drops
        // cannot both see a second live handle and skip teardown.
        let mut slot = SLOT.lock().unwrap_or_else(|e| e.into_inner());
        drop(self.0.take());
        if slot
            .as_ref()
            .is_some_and(|s| std::sync::Arc::strong_count(s) == 1)
        {
            drop(slot.take());
        }
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        // SAFETY: no users remain. The optional status may be null.
        unsafe { (self.api.lib_destroy)(self.lib, std::ptr::null_mut()) };
    }
}

#[cfg(unix)]
fn origin() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut info = std::mem::MaybeUninit::<libc::Dl_info>::uninit();
    // SAFETY: use a symbol in this image, not the path of the driver executable.
    unsafe {
        if libc::dladdr(origin as *const c_void, info.as_mut_ptr()) == 0 {
            return None;
        }
        let name = info.assume_init().dli_fname;
        if name.is_null() {
            return None;
        }
        let bytes = CStr::from_ptr(name).to_bytes();
        Some(
            Path::new(std::ffi::OsStr::from_bytes(bytes))
                .parent()?
                .to_owned(),
        )
    }
}

fn expand(path: &str) -> Result<PathBuf> {
    let path = Path::new(path);
    #[cfg(unix)]
    if let Ok(rest) = path.strip_prefix("$ORIGIN") {
        return Ok(origin().ok_or("cannot resolve $ORIGIN")?.join(rest));
    }
    std::path::absolute(path).map_err(|_| "invalid crypt_shared path")
}

fn open(path: &Path) -> Result<(Library, Api)> {
    // SAFETY: as for the original C API, the embedding application chooses a
    // trusted native module implementing the mongo_crypt_v1 ABI.
    let lib = unsafe { Library::new(path) }
        .map_err(|_| "error while opening candidate for crypt_shared dynamic library")?;
    let api = unsafe { Api::resolve(&lib) }?;
    if unsafe { (api.get_version_str)() }.is_null() {
        return Err("missing crypt_shared version");
    }
    Ok((lib, api))
}

impl Analyzer {
    pub fn load(paths: &[String], override_path: Option<&str>) -> Result<Option<Self>> {
        if paths.is_empty() && override_path.is_none() {
            return Ok(None);
        }
        let filename = format!("mongo_crypt_v1{}", std::env::consts::DLL_SUFFIX);
        let found = if let Some(path) = override_path {
            Some(open(&expand(path)?)?)
        } else {
            paths.iter().find_map(|path| {
                let file = if path == "$SYSTEM" {
                    PathBuf::from(&filename)
                } else {
                    expand(path).ok()?.join(&filename)
                };
                open(&file).ok()
            })
        };
        let mut slot = SLOT.lock().map_err(|_| "crypt_shared unavailable")?;
        if let Some(existing) = slot.as_ref() {
            let (_, api) = found.ok_or("failed to find the already loaded crypt_shared library")?;
            // The loader resolves symlinks and $SYSTEM to the same image.
            if !std::ptr::fn_addr_eq(existing.api.lib_create, api.lib_create) {
                return Err("attempted to load a second crypt_shared library");
            }
            return Ok(Some(Self(Some(existing.clone()))));
        }
        let Some((library, api)) = found else {
            return Ok(None);
        };
        // SAFETY: initialization is serialized and the vtable belongs to library.
        let lib = unsafe { (api.lib_create)(std::ptr::null_mut()) };
        if lib.is_null() {
            return Err("mongo_crypt_v1_lib_create failed");
        }
        *slot = Some(std::sync::Arc::new(Instance {
            _library: library,
            api,
            lib,
        }));
        Ok(Some(Self(slot.clone())))
    }

    fn instance(&self) -> &Instance {
        self.0.as_deref().expect("live analyzer")
    }
    pub fn version(&self) -> u64 {
        unsafe { (self.instance().api.get_version)() }
    }
    pub fn version_string(&self) -> &CStr {
        // SAFETY: static string validated at load and borrowed from this image.
        unsafe { CStr::from_ptr((self.instance().api.get_version_str)()) }
    }

    pub fn analyze(&self, ns: &str, cmd: &[u8]) -> std::result::Result<Vec<u8>, String> {
        bson::RawDocument::from_bytes(cmd).map_err(|_| "invalid query BSON")?;
        let len = u32::try_from(ns.len()).map_err(|_| "namespace too long")?;
        let ns = CString::new(ns).map_err(|_| "invalid namespace")?;
        let instance = self.instance();
        let api = instance.api;
        // SAFETY: the borrowed Instance keeps lib and all symbols alive. Each
        // call owns its temporary handles and reads output only on success.
        unsafe {
            let status = (api.status_create)();
            if status.is_null() {
                return Err("[crypt_shared] status_create failed".into());
            }
            let qa = (api.query_analyzer_create)(instance.lib, status);
            let mut size = 0;
            let out = if qa.is_null() {
                std::ptr::null_mut()
            } else {
                (api.analyze_query)(qa, cmd.as_ptr(), ns.as_ptr(), len, &mut size, status)
            };
            let err = (api.status_get_error)(status);
            let result = if err != 0 || out.is_null() {
                let msg = (api.status_get_explanation)(status);
                let msg = if msg.is_null() {
                    "unknown error".into()
                } else {
                    CStr::from_ptr(msg).to_string_lossy()
                };
                let version = self.version_string().to_string_lossy();
                let version = version
                    .strip_prefix("mongo_crypt_v1-dev-")
                    .unwrap_or(&version);
                let op = if qa.is_null() {
                    "query_analyzer_create"
                } else {
                    "analyze_query"
                };
                Err(format!(
                    "[crypt_shared {version}] \"{op}\" failed: {msg} [Error {err}, code {}]",
                    (api.status_get_code)(status)
                ))
            } else if !(5..=i32::MAX as u32).contains(&size) {
                Err("invalid crypt_shared output length".into())
            } else {
                Ok(std::slice::from_raw_parts(out, size as usize).to_vec())
            };
            (api.bson_free)(out);
            if !qa.is_null() {
                (api.query_analyzer_destroy)(qa);
            }
            (api.status_destroy)(status);
            result
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // The Analyzer uses a process-global slot: serialize the tests that load
    // the prepared crypt_shared fixture so they cannot race each other.
    static FIXTURE: Mutex<()> = Mutex::new(());

    fn fixture() -> std::sync::MutexGuard<'static, ()> {
        FIXTURE.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn reference_stubs() {
        let _guard = fixture();
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../libmongocrypt/cmake-build");
        let search = vec![dir.to_string_lossy().into_owned()];
        let different = dir.join("stubbed-crypt_shared-2.dll");
        let different = different.to_str().unwrap();
        assert!(
            Analyzer::load(&["/nonexistent".into()], None)
                .unwrap()
                .is_none()
        );
        assert!(Analyzer::load(&search, Some("/nonexistent")).is_err());
        let a = Analyzer::load(&search, None).unwrap().unwrap();
        assert_eq!(a.version_string(), c"stubbed-crypt_shared");
        let b = Analyzer::load(&search, None).unwrap().unwrap();
        assert!(Analyzer::load(&[], Some(different)).is_err());
        assert!(Analyzer::load(&["/nonexistent".into()], None).is_err());
        drop(a);
        let cmd = bson::rawdoc! {"find":"coll","$db":"db"};
        let reply = b.analyze("db.coll", cmd.as_bytes()).unwrap();
        let doc = bson::RawDocument::from_bytes(&reply).unwrap();
        assert!(
            doc.get_document("result")
                .unwrap()
                .get_bool("markedDocument")
                .unwrap()
        );
        drop(b);
        assert!(Analyzer::load(&[], Some(different)).unwrap().is_some());
    }

    fn lifecycle(dir: &str) {
        let _guard = fixture();
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        let search = [dir.to_string_lossy().into_owned()];
        let cmd = bson::rawdoc! {"find":"coll", "filter":{"x":1}, "jsonSchema":{},
        "isRemoteSchema":false, "$db":"db"};
        let query = |analyzer: &Analyzer| analyzer.analyze("db.coll", cmd.as_bytes()).unwrap();
        let baseline = query(&Analyzer::load(&search, None).unwrap().unwrap());
        assert!(SLOT.lock().unwrap().is_none());
        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let loaded = Analyzer::load(&search, None);
                    // All four references coexist, but the last release can
                    // occur in any worker. No extra owner keeps the slot alive.
                    barrier.wait();
                    let analyzer = loaded.unwrap().unwrap();
                    assert_eq!(query(&analyzer), baseline);
                });
            }
        });
        assert!(SLOT.lock().unwrap().is_none());
        assert_eq!(
            query(&Analyzer::load(&search, None).unwrap().unwrap()),
            baseline
        );
        assert!(SLOT.lock().unwrap().is_none());
    }

    #[test]
    fn concurrent_loads_queries_and_last_release_reopens() {
        lifecycle("../libmongocrypt/cmake-build");
    }

    #[test]
    #[ignore = "requires the prepared MongoDB 9.0 crypt_shared image"]
    fn concurrent_real_analyzer() {
        lifecycle("build/analyzer9/lib");
    }
}
