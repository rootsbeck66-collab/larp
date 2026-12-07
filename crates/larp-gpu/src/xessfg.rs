//! Intel XeSS-FG 2x on the native D3D12 swap chain. The proxy ABI and
//! UI_MODE_NONE default come from Darner's XeSS integration. Larp uses the
//! same submitted depth and motion-vector copies as its Streamline backend.

use std::ffi::{CStr, c_void};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use windows::core::{GUID, Interface};
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::{Direct3D12::*, Dxgi::*};
use windows::Win32::Graphics::Dxgi::Common::*;

type Handle = *mut c_void;
type Create = unsafe extern "C" fn(*mut c_void, *mut Handle) -> i32;
type Destroy = unsafe extern "C" fn(Handle) -> i32;
type Set = unsafe extern "C" fn(Handle, u32) -> i32;

#[repr(C)]
#[derive(Default)]
struct Init {
    application_swap_chain: *mut c_void,
    flags: u32,
    max_interpolated_frames: u32,
    creation_node_mask: u32,
    visible_node_mask: u32,
    buffer_heap: *mut c_void,
    buffer_heap_offset: u64,
    texture_heap: *mut c_void,
    texture_heap_offset: u64,
    pipeline_library: *mut c_void,
    ui_mode: u32,
}

#[repr(C)]
pub(crate) struct Constants {
    pub view: [[f32; 4]; 4],
    pub projection: [[f32; 4]; 4],
    pub jitter: [f32; 2],
    pub motion_scale: [f32; 2],
    pub reset: u32,
    pub frame_ms: f32,
}

#[repr(C)]
struct Resource {
    kind: u32,
    validity: u32,
    base: [u32; 2],
    size: [u32; 2],
    texture: *mut c_void,
    state: i32,
}

#[repr(C)]
#[derive(Default)]
struct Status {
    frames: u32,
    result: i32,
    enabled: u32,
}

#[repr(C)]
struct SleepMode {
    minimum_interval_us: u32,
    flags: u32,
}

const _: () = {
    assert!(size_of::<Init>() == 72);
    assert!(size_of::<Constants>() == 152);
    assert!(size_of::<Resource>() == 40);
    assert!(size_of::<Status>() == 12);
};

struct Api {
    _fg: crate::slfg::Library,
    _xell: crate::slfg::Library,
    create: Create,
    destroy: Destroy,
    xell_create: Create,
    xell_destroy: Destroy,
    xell_sleep_mode: unsafe extern "C" fn(Handle, *const SleepMode) -> i32,
    xell_marker: unsafe extern "C" fn(Handle, u32, u32) -> i32,
    bind_xell: unsafe extern "C" fn(Handle, Handle) -> i32,
    init: unsafe extern "C" fn(Handle, HWND, *const DXGI_SWAP_CHAIN_DESC1, *const c_void, *mut c_void, *mut c_void, *const Init) -> i32,
    swap_chain: unsafe extern "C" fn(Handle, *const GUID, *mut *mut c_void) -> i32,
    constants: unsafe extern "C" fn(Handle, u32, *const Constants) -> i32,
    resource: unsafe extern "C" fn(Handle, *mut c_void, u32, *const Resource) -> i32,
    enable: Set,
    present_id: Set,
    status: unsafe extern "C" fn(Handle, *mut Status) -> i32,
}

static API: OnceLock<Result<Api, String>> = OnceLock::new();
static LIVE: AtomicBool = AtomicBool::new(false);
static SHOWN: AtomicU32 = AtomicU32::new(1);
static INPUT_FLAGS: AtomicU32 = AtomicU32::new(1);

pub(crate) fn requested() -> bool {
    static REQUESTED: OnceLock<bool> = OnceLock::new();
    *REQUESTED.get_or_init(|| std::env::var_os("LARP_XESS_FRAMEGEN").is_some_and(|v| v == "1"))
}

pub(crate) fn note_flags(inverted: bool, jittered: bool) {
    INPUT_FLAGS.store(u32::from(inverted) | (u32::from(jittered) << 4), Relaxed);
}

pub(crate) fn shown() -> Option<u32> {
    LIVE.load(Relaxed).then(|| SHOWN.load(Relaxed))
}

impl Api {
    fn load() -> Result<Self, String> {
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
        };
        let dir = if let Some(path) = std::env::var_os("LARP_XESS_DIR").filter(|p| !p.is_empty()) {
            std::path::absolute(path)
        } else {
            std::env::current_exe().map(|p| p.with_file_name("xess"))
        }.map_err(|e| format!("resolving XeSS SDK directory: {e}"))?;
        let open = |path: &Path| {
            crate::slfg::verify_sdk_signature(path)?;
            let file = crate::slfg::wide(path);
            // SAFETY: an absolute NUL-terminated path, with a restricted DLL search.
            let module = unsafe { LoadLibraryExW(file.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) };
            if module.is_null() {
                return Err(format!("loading {}: {}", path.display(), std::io::Error::last_os_error()));
            }
            Ok(crate::slfg::Library(module))
        };
        let xell = open(&dir.join("libxell.dll"))?;
        let fg = open(&dir.join("libxess_fg.dll"))?;
        let find = |library: &crate::slfg::Library, name: &CStr| {
            // SAFETY: the library is live and the export name is NUL-terminated.
            unsafe { GetProcAddress(library.0, name.as_ptr().cast()) }
                .ok_or_else(|| format!("missing XeSS export {}", name.to_string_lossy()))
        };
        macro_rules! export {
            ($library:ident, $name:literal) => {
                // SAFETY: the destination type matches this export in the XeSS 3 SDK.
                unsafe { std::mem::transmute(find(&$library, $name)?) }
            };
        }
        Ok(Self {
            create: export!(fg, c"xefgSwapChainD3D12CreateContext"),
            destroy: export!(fg, c"xefgSwapChainDestroy"),
            xell_create: export!(xell, c"xellD3D12CreateContext"),
            xell_destroy: export!(xell, c"xellDestroyContext"),
            xell_sleep_mode: export!(xell, c"xellSetSleepMode"),
            xell_marker: export!(xell, c"xellAddMarkerData"),
            bind_xell: export!(fg, c"xefgSwapChainSetLatencyReduction"),
            init: export!(fg, c"xefgSwapChainD3D12InitFromSwapChainDesc"),
            swap_chain: export!(fg, c"xefgSwapChainD3D12GetSwapChainPtr"),
            constants: export!(fg, c"xefgSwapChainTagFrameConstants"),
            resource: export!(fg, c"xefgSwapChainD3D12TagFrameResource"),
            enable: export!(fg, c"xefgSwapChainSetEnabled"),
            present_id: export!(fg, c"xefgSwapChainSetPresentId"),
            status: export!(fg, c"xefgSwapChainGetLastPresentStatus"),
            _fg: fg,
            _xell: xell,
        })
    }
}

pub(crate) struct Context {
    api: &'static Api,
    fg: Handle,
    xell: Handle,
    flags: u32,
    id: u32,
    enabled: bool,
    reset: bool,
    last_frame: Option<Instant>,
    timing: PresentTiming,
    inputs: Option<crate::dlssfg::ForStreamline>,
    reported: bool,
}

/// Time spent inside DXGI Present, separately from the title's frame time.
#[derive(Default)]
struct PresentTiming {
    since: Option<Instant>,
    calls: u32,
    generated: u32,
    blocked: u32,
    longest: Duration,
}

impl PresentTiming {
    fn record(&mut self, took: Duration, generated: u32) {
        let since = self.since.get_or_insert_with(Instant::now);
        self.calls += 1;
        self.generated += generated;
        self.blocked += u32::from(took >= Duration::from_millis(50));
        self.longest = self.longest.max(took);
        if since.elapsed() >= Duration::from_secs(5) {
            tracing::info!(
                calls = self.calls,
                generated = self.generated,
                over_50_ms = self.blocked,
                longest_ms = self.longest.as_millis(),
                "XeSS-FG: time inside DXGI Present"
            );
            *self = Self::default();
        }
    }
}

// SAFETY: the host serialises access through its presenter mutex.
unsafe impl Send for Context {}

impl Drop for Context {
    fn drop(&mut self) {
        LIVE.store(false, Relaxed);
        SHOWN.store(1, Relaxed);
        // SAFETY: these contexts are owned here and the proxy has already been released.
        unsafe {
            if !self.fg.is_null() { (self.api.destroy)(self.fg); }
            if !self.xell.is_null() { (self.api.xell_destroy)(self.xell); }
        }
    }
}

fn checked(stage: &str, code: i32) -> Result<(), String> {
    if code == 0 { Ok(()) } else { Err(format!("{stage} returned {code}")) }
}

pub(crate) fn create(
    device: &ID3D12Device, queue: &ID3D12CommandQueue, factory: &IDXGIFactory2,
    hwnd: HWND, desc: &DXGI_SWAP_CHAIN_DESC1,
) -> Result<(IDXGISwapChain3, Context), String> {
    if desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT {
        return Err("FP16 swap-chain format is unsupported by XeSS-FG".to_owned());
    }
    let api = API.get_or_init(Api::load).as_ref().map_err(Clone::clone)?;
    let flags = INPUT_FLAGS.load(Relaxed);
    let mut ctx = Context {
        api, fg: std::ptr::null_mut(), xell: std::ptr::null_mut(),
        flags, id: 0, enabled: false, reset: true, last_frame: None, timing: PresentTiming::default(),
        inputs: None, reported: false,
    };
    let params = Init { flags, max_interpolated_frames: 1, ui_mode: 1, ..Init::default() };
    let mut raw = std::ptr::null_mut();
    // SAFETY: live native D3D12 and DXGI objects, writable outputs and the SDK's ABI.
    unsafe {
        checked("XeLL create", (api.xell_create)(device.as_raw(), &mut ctx.xell))?;
        checked("XeSS-FG create", (api.create)(device.as_raw(), &mut ctx.fg))?;
        if ctx.xell.is_null() || ctx.fg.is_null() {
            return Err("Intel SDK returned a null context".to_owned());
        }
        let mode = SleepMode { minimum_interval_us: 0, flags: 1 };
        checked("XeLL low-latency mode", (api.xell_sleep_mode)(ctx.xell, &mode))?;
        checked("XeSS-FG bind XeLL", (api.bind_xell)(ctx.fg, ctx.xell))?;
        checked("XeSS-FG init", (api.init)(ctx.fg, hwnd, desc, std::ptr::null(), queue.as_raw(), factory.as_raw(), &params))?;
        checked("XeSS-FG swap chain", (api.swap_chain)(ctx.fg, &IDXGISwapChain3::IID, &mut raw))?;
    }
    if raw.is_null() {
        return Err("Intel SDK returned a null swap chain".to_owned());
    }
    // SAFETY: the SDK returns an owned COM reference of the requested interface.
    let proxy = unsafe { IDXGISwapChain3::from_raw(raw) };
    LIVE.store(true, Relaxed);
    tracing::info!(flags, "XeSS-FG 2x proxy created (interpolated HUD)");
    Ok((proxy, ctx))
}

impl Context {
    pub(crate) fn correct_flags(&self) -> bool {
        static CORRECTED: AtomicBool = AtomicBool::new(false);
        self.flags != INPUT_FLAGS.load(Relaxed) && !CORRECTED.swap(true, Relaxed)
    }

    pub(crate) fn reset(&mut self) {
        self.enable(false);
        self.inputs = None;
        self.reset = true;
        self.last_frame = None;
        SHOWN.store(1, Relaxed);
    }

    fn enable(&mut self, on: bool) {
        if on != self.enabled {
            // SAFETY: this context is active on the presentation path.
            let code = unsafe { (self.api.enable)(self.fg, u32::from(on)) };
            if code < 0 {
                static WARNED: AtomicBool = AtomicBool::new(false);
                if !WARNED.swap(true, Relaxed) {
                    tracing::warn!(code, "XeSS-FG could not switch frame generation");
                }
            } else {
                self.enabled = on;
            }
        }
    }

    pub(crate) fn before_present(&mut self, list: &ID3D12GraphicsCommandList, allow: bool) {
        let now = Instant::now();
        // After a stall, keep the new frame as history without blending it
        // with the frame from before the interruption.
        let gap = self.last_frame.replace(now).is_some_and(|last| now.duration_since(last) >= Duration::from_millis(250));
        self.id = self.id.wrapping_add(1).max(1);
        let frame = crate::dlssfg::for_streamline().filter(|_| allow);
        let mut tagged = false;
        if let Some(frame) = frame {
            let constants = frame.xess_constants(self.reset || gap);
            let flags = frame.xess_flags();
            if frame.render != frame.vectors_size || frame.render.contains(&0) {
                static WARNED: AtomicBool = AtomicBool::new(false);
                if !WARNED.swap(true, Relaxed) {
                    tracing::warn!(depth = ?frame.render, motion = ?frame.vectors_size, "XeSS-FG needs matching depth and motion-vector extents; presenting at 1x");
                }
            } else if flags == self.flags {
                let tags = [(1, &frame.depth, frame.render), (2, &frame.vectors, frame.vectors_size)];
                // SAFETY: one frame's copied textures are in their state of rest and retained through Present.
                let code = unsafe { (self.api.constants)(self.fg, self.id, &constants) };
                tagged = code >= 0;
                for (kind, texture, size) in tags {
                    let tag = Resource {
                        kind, validity: 0, base: [0, 0], size, texture: texture.as_raw(),
                        state: D3D12_RESOURCE_STATE_NON_PIXEL_SHADER_RESOURCE.0,
                    };
                    // SAFETY: an open graphics list and a live texture in the declared state.
                    tagged &= unsafe { (self.api.resource)(self.fg, list.as_raw(), self.id, &tag) } >= 0;
                }
                self.inputs = Some(frame);
            } else {
                static WARNED: AtomicBool = AtomicBool::new(false);
                if !WARNED.swap(true, Relaxed) {
                    tracing::warn!(flags, configured = self.flags, "XeSS-FG: input flags differ from the proxy; presenting at 1x");
                }
            }
        }
        // SAFETY: a valid context and a unique ID for the upcoming present.
        tagged &= unsafe { (self.api.present_id)(self.fg, self.id) } >= 0;
        self.enable(tagged);
        self.reset = !tagged || !self.enabled;
    }

    pub(crate) fn after_present(&mut self, succeeded: bool, took: Duration) {
        if self.enabled {
            // SAFETY: the XeLL context is live and this present used this ID.
            unsafe { (self.api.xell_marker)(self.xell, self.id, 5) };
        }
        let mut status = Status::default();
        // SAFETY: a live context and a writable status structure.
        let code = if succeeded { unsafe { (self.api.status)(self.fg, &mut status) } } else { -1 };
        let shown = if code == 0 && status.result >= 0 && status.enabled != 0 { status.frames.clamp(1, 2) } else { 1 };
        self.timing.record(took, shown - 1);
        crate::overlay::perf::xess_generated(shown - 1);
        SHOWN.store(shown, Relaxed);
        if shown == 2 && !self.reported {
            tracing::info!("XeSS-FG: first generated frame confirmed by Intel SDK");
            self.reported = true;
        }
        self.inputs = None;
    }

    pub(crate) fn present_begin(&self) {
        if self.enabled {
            // The built-in Reflex path owns Larp's simulation timing. Fill in
            // XeLL's phases at present with the same fallback as Darner.
            for phase in 0..=4 {
                // SAFETY: live XeLL context and valid markers for this present ID.
                unsafe { (self.api.xell_marker)(self.xell, self.id, phase) };
            }
        }
    }
}
