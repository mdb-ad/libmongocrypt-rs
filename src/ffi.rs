//! Safety contract for all exports: non-null handles are live objects from this
//! library, destruction is exclusive. Crypt and independent KMS children may
//! be used concurrently. Finish all child calls before parent kms_done/drop.
//! C supplies readable input spans and writable, non-aliasing output slots.
//! Views into context buffers are read-only and expire at context destruction.
use crate::{
    Key, Result,
    aws::{Credentials, Master},
    crypto::Backend,
    engine::{Client, Context},
    keys,
    kms::Child,
};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
    sync::{Arc, Mutex},
};

#[repr(C)]
pub(crate) struct Binary {
    pub(crate) data: *mut c_void,
    pub(crate) len: u32,
}

impl Binary {
    unsafe fn read(&self) -> Result<&[u8]> {
        if self.data.is_null() {
            return Err("option must be non-NULL");
        }
        // SAFETY: input is borrowed only for this call. u32 fits isize on 64-bit targets.
        Ok(unsafe { slice::from_raw_parts(self.data.cast(), self.len as usize) })
    }

    fn view(&mut self, bytes: &[u8]) -> Result<()> {
        self.len = bytes.len().try_into().map_err(|_| "binary too large")?;
        self.data = bytes.as_ptr().cast_mut().cast();
        Ok(())
    }
}

#[derive(Default, Clone)]
pub(crate) struct Status(pub(crate) Option<CString>, i32, u32);

impl Status {
    fn fail(&mut self, msg: &str) -> bool {
        self.0 = Some(CString::new(msg).unwrap_or_default());
        self.1 = 1;
        self.2 = 1;
        false
    }
}

#[derive(Default)]
pub(crate) struct Config {
    analysis: crate::command::Settings,
    providers: keys::Providers,
    backend: Backend,
    ttl: Option<u64>,
    retry: bool,
    credentials_state: bool,
    client: Option<Arc<Client>>,
    initialized: bool,
    status: Status,
}
pub(crate) type Crypt = Mutex<Config>;
struct Ctx {
    inner: Context,
    status: Status,
}

fn owned<T>(item: T) -> *mut T {
    Box::into_raw(Box::new(item))
}

// No Rust unwinding across the C boundary. The default is false, NULL, or ERROR.
macro_rules! export {
    (fn $name:ident($($arg:ident: $ty:ty),*) -> $ret:ty $body:block) => {
        #[unsafe(no_mangle)]
        unsafe extern "C" fn $name($($arg:$ty),*) -> $ret {
            catch_unwind(AssertUnwindSafe(|| $body)).unwrap_or_default()
        }
    };
}

macro_rules! destroy {
    ($name:ident, $ty:ty) => {
        export! {fn $name(p: *mut $ty) -> () {
            // SAFETY: the corresponding constructor transferred this Box to C.
            if !p.is_null() { drop(unsafe { Box::from_raw(p) }); }
        }}
    };
}

destroy!(mongocrypt_binary_destroy, Binary);
destroy!(mongocrypt_status_destroy, Status);
destroy!(mongocrypt_destroy, Crypt);
destroy!(mongocrypt_ctx_destroy, Ctx);

export! {fn mongocrypt_version(len: *mut u32) -> *const c_char {
    // The Rust driver parses SemVer; PyMongoCrypt accepts the same hyphenated
    // prerelease and normalizes it to .dev0 under PEP 440.
    let version = c"1.21.5-dev0+rust.experimental.0.1.0";
    if let Some(n) = unsafe {len.as_mut()} { *n = version.count_bytes() as u32; }
    version.as_ptr()
}}
export! {fn mongocrypt_binary_new() -> *mut Binary {
    owned(Binary {data:ptr::null_mut(), len:0})
}}
export! {fn mongocrypt_binary_new_from_data(data:*mut u8, len:u32) -> *mut Binary {
    owned(Binary {data:data.cast(), len})
}}
export! {fn mongocrypt_binary_data(p:*const Binary) -> *mut u8 {
    unsafe {p.as_ref()}.map_or(ptr::null_mut(), |b| b.data.cast())
}}
export! {fn mongocrypt_binary_len(p:*const Binary) -> u32 {
    unsafe {p.as_ref()}.map_or(0, |b| b.len)
}}
export! {fn mongocrypt_status_new() -> *mut Status { owned(Status::default()) }}
export! {fn mongocrypt_status_ok(p:*mut Status) -> bool {
    unsafe {p.as_ref()}.is_some_and(|s| s.1 == 0)
}}
export! {fn mongocrypt_status_type(p:*mut Status) -> i32 {
    unsafe {p.as_ref()}.map_or(1, |s|s.1)
}}
export! {fn mongocrypt_status_code(p:*mut Status) -> u32 {
    unsafe {p.as_ref()}.map_or(1, |s|s.2)
}}
export! {fn mongocrypt_status_message(p:*mut Status, len:*mut u32) -> *const c_char {
    let Some(msg) = unsafe {p.as_ref()}.and_then(|s|s.0.as_ref()) else {return ptr::null()};
    if let Some(n) = unsafe {len.as_mut()} { *n = msg.as_bytes().len() as u32; }
    msg.as_ptr()
}}
export! {fn mongocrypt_new() -> *mut Crypt { owned(Crypt::default()) }}

export! {fn mongocrypt_status_set(p:*mut Status, kind:i32, code:u32, msg:*const c_char, len:i32) -> () {
    let Some(status) = (unsafe {p.as_mut()}) else {return};
    let text=if msg.is_null() || len==0 {&[][..]} else if len<0 {
        unsafe {CStr::from_ptr(msg)}.to_bytes()
    }else{unsafe {slice::from_raw_parts(msg.cast(),len as usize-1)}};
    *status=if kind==0 {Status::default()}else{Status(Some(CString::new(text).unwrap_or_default()),kind,code)};
}}

unsafe fn option(p: *mut Crypt, f: impl FnOnce(&mut Config) -> Result<()>) -> bool {
    unsafe { option_with_error(p, f) }
}

unsafe fn option_with_error<E: AsRef<str>>(
    p: *mut Crypt,
    f: impl FnOnce(&mut Config) -> std::result::Result<(), E>,
) -> bool {
    let Some(mut c) = unsafe { p.as_ref() }.and_then(|c| c.lock().ok()) else {
        return false;
    };
    if c.initialized {
        return c.status.fail("cannot set options after init");
    }
    match f(&mut c) {
        Ok(()) => true,
        Err(e) => c.status.fail(e.as_ref()),
    }
}

pub(crate) unsafe fn configure(p: *mut Crypt, f: impl FnOnce(&mut Backend) -> Result<()>) -> bool {
    unsafe { option(p, |c| f(&mut c.backend)) }
}

export! {fn mongocrypt_is_crypto_available() -> bool {true}}
unsafe fn text<'a>(p: *const c_char, len: i32, err: &'static str) -> Result<&'a str> {
    if p.is_null() || len < -1 {
        return Err(err);
    }
    let bytes = if len == -1 {
        unsafe { CStr::from_ptr(p) }.to_bytes()
    } else {
        unsafe { slice::from_raw_parts(p.cast(), len as usize) }
    };
    if bytes.contains(&0) {
        return Err(err);
    }
    std::str::from_utf8(bytes).map_err(|_| err)
}
export! {fn mongocrypt_setopt_kms_provider_aws(p:*mut Crypt,access:*const c_char,alen:i32,secret:*const c_char,slen:i32)->bool {
    unsafe {option(p,|c|{
        if c.providers.contains_key("aws"){return Err("aws kms provider already set");}
        let creds=Credentials::new(text(access,alen,"invalid aws access key id")?,text(secret,slen,"invalid aws secret access key")?,None)?;
        c.providers.insert("aws".into(),keys::Provider::Aws(Some(creds)));
        Ok(())
    })}
}}
export! {fn mongocrypt_setopt_key_expiration(p:*mut Crypt,ms:u64) -> bool {
    unsafe {option(p,|c| {c.ttl=Some(ms);Ok(())})}
}}
export! {fn mongocrypt_setopt_kms_providers(p:*mut Crypt,doc:*mut Binary) -> bool {
    unsafe {option_with_error(p,|c| {
        let providers=keys::providers(doc.as_ref().ok_or("invalid KMS providers")?.read()?)?;
        if providers.keys().any(|name|c.providers.contains_key(name)){return Err(String::from("duplicate KMS provider"));}
        c.providers.extend(providers);
        Ok(())
    })}
}}
export! {fn mongocrypt_setopt_kms_provider_local(p:*mut Crypt, key:*mut Binary) -> bool {
    unsafe {option(p,|c| {
        if c.providers.contains_key("local"){return Err("local kms provider already set");}
        let bytes=key.as_ref().ok_or("invalid key")?.read()?.try_into().map_err(|_|"local key must be 96 bytes")?;
        c.providers.insert("local".into(),keys::Provider::Local(Key::new(bytes)));
        Ok(())
    })}
}}
export! {fn mongocrypt_init(p:*mut Crypt) -> bool {
    let Some(mut c) = unsafe {p.as_ref()}.and_then(|p|p.lock().ok()) else {return false};
    if c.status.0.is_some() {return false;}
    if c.initialized {return c.status.fail("already initialized");}
    if c.providers.is_empty() {return c.status.fail("no kms provider set");}
    if !c.credentials_state && matches!(c.providers.get("aws"), Some(keys::Provider::Aws(None))){
        return c.status.fail("on-demand credentials not enabled");
    }
    if let Some(name)=c.analysis.conflict(){
        let message=format!("{name} is present in both schema_map and encrypted_field_config_map");
        return c.status.fail(&message);
    }
    let analysis=match crate::command::AnalysisConfig::new(std::mem::take(&mut c.analysis)) {
        Ok(cfg)=>cfg,Err(e)=>return c.status.fail(e),
    };
    let mut client=Client::new(std::mem::take(&mut c.providers),std::mem::take(&mut c.backend),c.ttl.unwrap_or(60000),analysis);
    client.retry=c.retry;
    c.client=Some(Arc::new(client));
    c.initialized = true;
    true
}}
export! {fn mongocrypt_status(p:*mut Crypt, out:*mut Status) -> bool {
    let Some(c) = unsafe {p.as_ref()}.and_then(|p|p.lock().ok()) else {return false};
    let Some(status) = (unsafe {out.as_mut()}) else {return false};
    *status = c.status.clone();
    status.0.is_none()
}}
export! {fn mongocrypt_ctx_new(p:*mut Crypt) -> *mut Ctx {
    let Some(mut c) = unsafe {p.as_ref()}.and_then(|p|p.lock().ok()) else {return ptr::null_mut()};
    if !c.initialized {
        c.status.fail("cannot create context from uninitialized crypt");
        return ptr::null_mut();
    }
    let Some(client) = c.client.clone() else {return ptr::null_mut()};
    owned(Ctx {inner: Context::new(client), status:Status::default()})
}}
export! {fn mongocrypt_ctx_status(p:*mut Ctx, out:*mut Status) -> bool {
    let (Some(ctx), Some(status)) = (unsafe {p.as_ref()}, unsafe {out.as_mut()}) else {return false};
    *status = ctx.status.clone();
    status.0.is_none()
}}
export! {fn mongocrypt_ctx_state(p:*mut Ctx) -> i32 {
    let Some(ctx) = (unsafe {p.as_mut()}) else {return 0};
    if ctx.status.0.is_some() {return 0;}
    ctx.inner.state().unwrap_or_else(|e| {ctx.status.fail(e); 0})
}}

unsafe fn apply(p: *mut Ctx, f: impl FnOnce(&mut Context) -> Result<()>) -> bool {
    // SAFETY: each operation context is exclusively borrowed for one call.
    let Some(c) = (unsafe { p.as_mut() }) else {
        return false;
    };
    if c.status.0.is_some() {
        return false;
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| f(&mut c.inner)));
    if let Some(status) = crate::hooks::take_failure() {
        c.status = status;
        return false;
    }
    match outcome {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            let detail = c.inner.detail.take();
            let msg = detail.as_deref().unwrap_or(e);
            c.status.fail(msg);
            if msg.starts_with("[crypt_shared") {
                c.status.1 = 3;
            }
            false
        }
        Err(_) => c.status.fail("internal error"),
    }
}

export! {fn mongocrypt_ctx_setopt_algorithm(p:*mut Ctx, name:*const c_char, len:i32) -> bool {
    // SAFETY: -1 selects a NUL-terminated string; otherwise C supplies len bytes.
    unsafe {apply(p, |ctx| {
        if len < -1 {return Err("invalid algorithm length");}
        if name.is_null() {return Err("passed null algorithm");}
        let bytes = if len == -1 {CStr::from_ptr(name).to_bytes()} else {slice::from_raw_parts(name.cast(), len as usize)};
        ctx.set_algorithm(bytes)
    })}
}}

macro_rules! input {
    ($name:ident, $method:ident $(, $opt:expr)?) => {
        export! {fn $name(p:*mut Ctx, input:*mut Binary) -> bool {
            unsafe {apply(p, |ctx| {
                let bytes = input.as_ref().ok_or("option must be non-NULL")?.read()?;
                ctx.$method(bytes $(, $opt)?)
            })}
        }}
    };
}
input!(mongocrypt_ctx_setopt_key_id, set_id);
input!(mongocrypt_ctx_setopt_index_key_id, set_index);
input!(mongocrypt_ctx_setopt_key_alt_name, set_alias);
input!(mongocrypt_ctx_setopt_key_material, set_material);
input!(mongocrypt_ctx_setopt_key_encryption_key, set_kek);
input!(mongocrypt_ctx_rewrap_many_datakey_init, rewrap);
input!(mongocrypt_ctx_decrypt_init, auto);
export! {fn mongocrypt_ctx_setopt_masterkey_local(p:*mut Ctx) -> bool {
    unsafe {apply(p,|ctx|ctx.set_provider(Master::local("local")))}
}}
export! {fn mongocrypt_ctx_setopt_masterkey_aws(p:*mut Ctx,region:*const c_char,rlen:i32,key:*const c_char,klen:i32)->bool {
    unsafe{apply(p,|ctx|ctx.set_provider(Master::aws("aws",text(region,rlen,"invalid region")?,text(key,klen,"invalid cmk")?,None)?))}
}}
export! {fn mongocrypt_ctx_setopt_masterkey_aws_endpoint(p:*mut Ctx,endpoint:*const c_char,len:i32)->bool {
    unsafe{apply(p,|ctx|ctx.set_endpoint(text(endpoint,len,"Invalid endpoint")?))}
}}
export! {fn mongocrypt_ctx_datakey_init(p:*mut Ctx) -> bool {
    unsafe {apply(p,Context::datakey)}
}}
input!(mongocrypt_ctx_explicit_encrypt_init, init, false);
input!(mongocrypt_ctx_explicit_decrypt_init, init, true);
input!(mongocrypt_ctx_mongo_feed, feed);

export! {fn mongocrypt_ctx_mongo_done(p:*mut Ctx) -> bool {
    unsafe {apply(p, Context::done)}
}}
export! {fn mongocrypt_ctx_mongo_op(p:*mut Ctx, out:*mut Binary) -> bool {
    unsafe {apply(p, |ctx| out.as_mut().ok_or("invalid output")?.view(ctx.mongo_op()?))}
}}
export! {fn mongocrypt_ctx_finalize(p:*mut Ctx, out:*mut Binary) -> bool {
    unsafe {apply(p, |ctx| out.as_mut().ok_or("invalid output")?.view(ctx.finalize()?))}
}}

// These opt-ins affect only remote KMS or query analysis; local explicit
// operations never request those states or generate log messages.
type Log = Option<unsafe extern "C" fn(i32, *const c_char, u32, *mut c_void)>;
macro_rules! opt_in {
    ($name:ident $(,$arg:ident:$ty:ty)*) => {
        export! {fn $name(p:*mut Crypt $(,$arg:$ty)*) -> bool {unsafe {option(p,|_|Ok(()))}}}
    };
}
export! {fn mongocrypt_setopt_retry_kms(p:*mut Crypt, enabled:bool)->bool {
    unsafe{option(p,|c|{c.retry=enabled;Ok(())})}
}}
opt_in!(mongocrypt_setopt_log_handler,_callback:Log,_ctx:*mut c_void);
opt_in!(mongocrypt_setopt_use_range_v2);
export! {fn mongocrypt_setopt_enable_multiple_collinfo(p:*mut Crypt) -> bool {
    unsafe {option(p,|c|{c.analysis.multiple=true;Ok(())})}
}}
export! {fn mongocrypt_setopt_use_need_kms_credentials_state(p:*mut Crypt) -> () {
    unsafe{option(p,|c|{c.credentials_state=true;Ok(())})};
}}
export! {fn mongocrypt_setopt_use_need_mongo_collinfo_with_db_state(p:*mut Crypt) -> () {
    unsafe {option(p,|c|{c.analysis.with_db=true;Ok(())})};
}}
export! {fn mongocrypt_setopt_bypass_query_analysis(p:*mut Crypt) -> () {
    unsafe {option(p,|c|{c.analysis.bypass=true;Ok(())})};
}}
unsafe fn path_string(path: *const c_char) -> Result<String> {
    if path.is_null() {
        return Err("invalid crypt_shared path");
    }
    unsafe { CStr::from_ptr(path) }
        .to_str()
        .map(str::to_owned)
        .map_err(|_| "invalid crypt_shared path")
}
export! {fn mongocrypt_setopt_append_crypt_shared_lib_search_path(p:*mut Crypt,path:*const c_char) -> () {
    unsafe {option(p,|c|{c.analysis.paths.push(path_string(path)?);Ok(())})};
}}
export! {fn mongocrypt_crypt_shared_lib_version_string(p:*const Crypt,len:*mut u32) -> *const c_char {
    let Some(c)=unsafe {p.as_ref()}.and_then(|p|p.lock().ok()) else {return ptr::null()};
    let version=c.client.as_ref().and_then(|client|client.analysis.shared.as_ref()).map(|lib|lib.version_string());
    if let Some(n)=unsafe {len.as_mut()} {*n=version.map_or(0,|v|v.count_bytes() as u32);}
    version.map_or(ptr::null(),|v|v.as_ptr())
}}
export! {fn mongocrypt_crypt_shared_lib_version(p:*const Crypt) -> u64 {
    let Some(c)=unsafe {p.as_ref()}.and_then(|p|p.lock().ok()) else {return 0};
    c.client.as_ref().and_then(|client|client.analysis.shared.as_ref()).map_or(0,|lib|lib.version())
}}
export! {fn mongocrypt_ctx_encrypt_init(p:*mut Ctx,db:*const c_char,len:i32,cmd:*mut Binary) -> bool {
    unsafe {apply(p,|ctx|{
        if db.is_null() || len < -1 {return Err("invalid db");}
        let bytes=if len==-1 {CStr::from_ptr(db).to_bytes()}else{slice::from_raw_parts(db.cast(),len as usize)};
        let db=std::str::from_utf8(bytes).map_err(|_|"invalid db")?;
        ctx.encrypt_command(db,cmd.as_ref().ok_or("invalid command")?.read()?)
    })}
}}
export! {fn mongocrypt_ctx_mongo_db(p:*mut Ctx) -> *const c_char {
    let mut result=ptr::null();
    unsafe {apply(p,|ctx|{result=ctx.mongo_db()?.as_ptr();Ok(())})};
    result
}}

input!(mongocrypt_ctx_explicit_encrypt_expression_init, expression);
input!(mongocrypt_ctx_setopt_algorithm_range, set_range);
input!(mongocrypt_ctx_setopt_algorithm_text, set_text);
export! {fn mongocrypt_ctx_setopt_contention_factor(p:*mut Ctx,factor:i64) -> bool {
    unsafe{apply(p,|ctx|ctx.set_contention(factor))}
}}
export! {fn mongocrypt_ctx_setopt_query_type(p:*mut Ctx,query:*const c_char,n:i32) -> bool {
    unsafe{apply(p,|ctx|{
        if n < -1{return Err("Invalid query_type string length");}
        if query.is_null(){return Err("Invalid null query_type string");}
        let bytes=if n==-1{CStr::from_ptr(query).to_bytes()}else{slice::from_raw_parts(query.cast(),n as usize)};
        ctx.set_query(bytes)
    })}
}}
input!(mongocrypt_ctx_provide_kms_providers, provide);
export! {fn mongocrypt_ctx_kms_done(p:*mut Ctx)->bool {unsafe{apply(p,Context::kms_done)}}}
export! {fn mongocrypt_ctx_next_kms_ctx(p:*mut Ctx)->*const Child {
    let mut result=ptr::null();
    unsafe{apply(p,|ctx|{result=ctx.next_kms()?.unwrap_or(ptr::null());Ok(())})};
    result
}}
export! {fn mongocrypt_kms_ctx_bytes_needed(p:*const Child)->u32 {unsafe{p.as_ref()}.map_or(0,Child::needed)}}
export! {fn mongocrypt_kms_ctx_usleep(p:*const Child)->i64 {unsafe{p.as_ref()}.map_or(0,Child::delay)}}
export! {fn mongocrypt_kms_ctx_endpoint(p:*const Child,out:*mut *const c_char)->bool {
    let (Some(k),Some(out))=(unsafe{p.as_ref()},unsafe{out.as_mut()}) else {return false};
    *out=k.endpoint.as_ptr();true
}}
export! {fn mongocrypt_kms_ctx_fail(p:*const Child)->bool {unsafe{p.as_ref()}.is_some_and(|k|k.feed(None).is_ok())}}
export! {fn mongocrypt_kms_ctx_feed_with_retry(p:*const Child,input:*const Binary,retry:*mut bool)->bool {
    let Some(retry)=(unsafe{retry.as_mut()}) else {return false};
    *retry=false;
    let (Some(k),Some(input))=(unsafe{p.as_ref()},unsafe{input.as_ref()}) else {return false};
    let Ok(bytes)=(unsafe{input.read()}) else {return false};
    match k.feed(Some(bytes)){Ok(r)=>{*retry=r;true},Err(_)=>false}
}}
export! {fn mongocrypt_kms_ctx_feed(p:*const Child,input:*const Binary)->bool {
    unsafe{mongocrypt_kms_ctx_feed_with_retry(p,input,&mut false)}
}}
export! {fn mongocrypt_kms_ctx_message(p:*const Child,out:*mut Binary)->bool {
    let (Some(k),Some(out))=(unsafe{p.as_ref()},unsafe{out.as_mut()}) else {return false};
    out.view(&k.message).is_ok()
}}
export! {fn mongocrypt_kms_ctx_status(p:*const Child,out:*mut Status)->bool {
    let (Some(k),Some(out))=(unsafe{p.as_ref()},unsafe{out.as_mut()}) else {return false};
    if let Some(msg)=k.error(){return out.fail(&msg);}
    *out=Status::default();true
}}
export! {fn mongocrypt_kms_ctx_get_kms_provider(p:*const Child,len:*mut u32)->*const c_char {
    let Some(k)=(unsafe{p.as_ref()}) else {return ptr::null()};
    if let Some(n)=unsafe{len.as_mut()}{*n=k.provider.as_bytes().len() as u32;}
    k.provider.as_ptr()
}}
export! {fn mongocrypt_setopt_set_crypt_shared_lib_path_override(p:*mut Crypt,path:*const c_char) -> () {
    unsafe {option(p,|c|{c.analysis.override_path=Some(path_string(path)?);Ok(())})};
}}
export! {fn mongocrypt_setopt_schema_map(p:*mut Crypt,input:*mut Binary) -> bool {
    unsafe {option(p,|c|c.analysis.set_map(input.as_ref().ok_or("invalid schema map")?.read()?))}
}}
export! {fn mongocrypt_setopt_encrypted_field_config_map(p:*mut Crypt,input:*mut Binary) -> bool {
    unsafe {option(p,|c|c.analysis.set_encrypted_fields(input.as_ref().ok_or("invalid encrypted field config")?.read()?))}
}}
