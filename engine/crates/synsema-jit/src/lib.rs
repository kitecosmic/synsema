//! El nivel nativo de Synsema (F4 de specs/compute-rendimiento.md): compila con Cranelift las tasks
//! calientes que la VM ya especializó y vuelve a la VM ante cualquier cosa que no pueda hacer.
//!
//! - `lower`: los análisis y la traducción a Cranelift. Sin `unsafe` (`forbid`).
//! - `abi`: el único módulo con `unsafe` (el contexto, la salida a la VM y la llamada).
//!
//! Core no depende de este crate: el binario lo instala al arrancar (`install`) y core lo usa por el
//! trait seguro `synsema_core::native_tier::NativeTier`. En wasm no existe.

#![deny(unsafe_code)]

#[allow(unsafe_code)]
mod abi;
mod lower;

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};

use cranelift_codegen::ir::types::I64;
use cranelift_codegen::ir::AbiParam;
use cranelift_codegen::settings::{self, Configurable};
use cranelift_codegen::Context;
use cranelift_frontend::FunctionBuilderContext;
use cranelift_jit::{JITBuilder, JITModule};
use cranelift_module::{FuncId, Linkage, Module};
use synsema_core::native_tier::{self, NUnit, NativeCode, NativeTier};

/// Cuánto código de máquina puede generar un hilo; después, todo sigue en la VM.
const MAX_CODE_BYTES: usize = 64 << 20;

struct Jit {
    module: JITModule,
    deopt: FuncId,
    reads: [FuncId; 8],
    index_int: Option<FuncId>,
    /// F4.8d: las escrituras (`home`, `home_local`, `path_root`, `path_step`, `path_set`, `append`, `append_owned`).
    writes: [FuncId; 6],
    append_owned: Option<FuncId>,
    /// F4.8d2: el host (`exec`, `host_home`).
    host: [FuncId; 2],
    bytes: usize,
}

thread_local! {
    /// El módulo de este hilo (`None` dentro: la plataforma no dejó crearlo; todo en la VM).
    static JIT: RefCell<Option<Option<Jit>>> = const { RefCell::new(None) };
}

/// Nombres únicos para las funciones (un módulo por hilo, que no se libera).
static NEXT: AtomicU64 = AtomicU64::new(0);

fn new_jit() -> Option<Jit> {
    let mut flags = settings::builder();
    flags.set("opt_level", "speed").ok()?;
    flags.set("enable_verifier", "true").ok()?;
    // Como `JITBuilder::with_flags`: relocaciones de largo alcance y, en x86-64, PIC.
    flags.set("use_colocated_libcalls", "false").ok()?;
    flags.set("is_pic", if cfg!(target_arch = "x86_64") { "true" } else { "false" }).ok()?;
    // v0.6.58 (B-r5-1): un frame de más de 4 KB (una task con ~80 locales vivos a través de la
    // llamada) saltaba la página de guarda de la pila y, en Windows, el proceso moría con
    // 0xC0000005 al recursar nativo. Cranelift sondea en línea sólo los frames de más de 4 KB.
    flags.set("enable_probestack", "true").ok()?;
    flags.set("probestack_strategy", "inline").ok()?;
    let isa = cranelift_native::builder().ok()?.finish(settings::Flags::new(flags)).ok()?;
    let mut jb = JITBuilder::with_isa(isa, cranelift_module::default_libcall_names());
    jb.symbol("synsema_jit_deopt", abi::synsema_jit_deopt as *const u8);
    jb.symbol("synsema_jit_index", abi::synsema_jit_index as *const u8);
    jb.symbol("synsema_jit_index_int", abi::synsema_jit_index_int as *const u8);
    jb.symbol("synsema_jit_prop", abi::synsema_jit_prop as *const u8);
    jb.symbol("synsema_jit_list_body", abi::synsema_jit_list_body as *const u8);
    jb.symbol("synsema_jit_list_elem", abi::synsema_jit_list_elem as *const u8);
    jb.symbol("synsema_jit_truthy", abi::synsema_jit_truthy as *const u8);
    jb.symbol("synsema_jit_length", abi::synsema_jit_length as *const u8);
    jb.symbol("synsema_jit_get", abi::synsema_jit_get as *const u8);
    jb.symbol("synsema_jit_const", abi::synsema_jit_const as *const u8);
    jb.symbol("synsema_jit_home", abi::synsema_jit_home as *const u8);
    jb.symbol("synsema_jit_home_local", abi::synsema_jit_home_local as *const u8);
    jb.symbol("synsema_jit_path_root", abi::synsema_jit_path_root as *const u8);
    jb.symbol("synsema_jit_path_step", abi::synsema_jit_path_step as *const u8);
    jb.symbol("synsema_jit_path_set", abi::synsema_jit_path_set as *const u8);
    jb.symbol("synsema_jit_append_owned", abi::synsema_jit_append_owned as *const u8);
    jb.symbol("synsema_jit_append", abi::synsema_jit_append as *const u8);
    jb.symbol("synsema_jit_exec", abi::synsema_jit_exec as *const u8);
    jb.symbol("synsema_jit_host_home", abi::synsema_jit_host_home as *const u8);
    let mut module = JITModule::new(jb);
    // Todo es una palabra (`i64`): el contexto, los punteros, los valores.
    let sig_of = |n: usize, ret: bool| {
        let mut sig = module.make_signature();
        for _ in 0..n {
            sig.params.push(AbiParam::new(I64));
        }
        if ret {
            sig.returns.push(AbiParam::new(I64));
        }
        sig
    };
    let (s_deopt, s_index, s_prop, s_1, s_2) = (sig_of(7, false), sig_of(6, true), sig_of(3, true), sig_of(2, true), sig_of(3, true));
    let (s_w2, s_w3, s_w6, s_w9, s_w5) = (sig_of(2, true), sig_of(3, true), sig_of(6, true), sig_of(9, true), sig_of(5, true));
    let deopt = module.declare_function("synsema_jit_deopt", Linkage::Import, &s_deopt).ok()?;
    let reads = [
        module.declare_function("synsema_jit_index", Linkage::Import, &s_index).ok()?,
        module.declare_function("synsema_jit_prop", Linkage::Import, &s_prop).ok()?,
        module.declare_function("synsema_jit_list_body", Linkage::Import, &s_1).ok()?,
        module.declare_function("synsema_jit_list_elem", Linkage::Import, &s_2).ok()?,
        module.declare_function("synsema_jit_truthy", Linkage::Import, &s_1).ok()?,
        module.declare_function("synsema_jit_length", Linkage::Import, &s_1).ok()?,
        module.declare_function("synsema_jit_get", Linkage::Import, &s_w5).ok()?,
        module.declare_function("synsema_jit_const", Linkage::Import, &s_1).ok()?,
    ];
    let writes = [
        module.declare_function("synsema_jit_home", Linkage::Import, &s_w3).ok()?,
        module.declare_function("synsema_jit_home_local", Linkage::Import, &s_w3).ok()?,
        module.declare_function("synsema_jit_path_root", Linkage::Import, &s_w2).ok()?,
        module.declare_function("synsema_jit_path_step", Linkage::Import, &s_w6).ok()?,
        module.declare_function("synsema_jit_path_set", Linkage::Import, &s_w9).ok()?,
        module.declare_function("synsema_jit_append", Linkage::Import, &s_w6).ok()?,
    ];
    let host = [
        module.declare_function("synsema_jit_exec", Linkage::Import, &s_w5).ok()?,
        module.declare_function("synsema_jit_host_home", Linkage::Import, &s_w3).ok()?,
    ];
    Some(Jit { module, deopt, reads, index_int: None, writes, append_owned: None, host, bytes: 0 })
}

// A failed plan is a normal fallback. Record only fixed stage names.
#[inline]
fn rejected<T>(_stage: &'static str) -> Option<T> {
    #[cfg(feature = "perf-diagnostics")]
    native_tier::diagnostics::backend_stage(_stage);
    None
}

fn compile_in(jit: &mut Jit, unit: &NUnit) -> Option<abi::Compiled> {
    if jit.bytes > MAX_CODE_BYTES {
        return rejected("code_budget");
    }
    let Some(mut plans) = lower::plan(unit) else {
        return rejected("plan");
    };
    let uid = NEXT.fetch_add(1, Ordering::Relaxed);
    let m = &mut jit.module;
    let mut ids = Vec::with_capacity(unit.funcs.len());
    let mut sigs = Vec::with_capacity(unit.funcs.len());
    for (i, f) in unit.funcs.iter().enumerate() {
        // La convención de la plataforma (`make_signature`): la misma con la que se declara, se
        // compila y se llama.
        let mut sig = m.make_signature();
        lower::signature(&mut sig, plans[i].nargs(f));
        ids.push(m.declare_function(&format!("synsema_f{uid}_{i}"), Linkage::Local, &sig).ok()?);
        sigs.push(sig);
    }
    let mut esig = m.make_signature();
    esig.params.push(AbiParam::new(I64));
    esig.params.push(AbiParam::new(I64));
    esig.returns.push(AbiParam::new(I64));
    let entry = m.declare_function(&format!("synsema_e{uid}"), Linkage::Local, &esig).ok()?;

    let mut ctx = Context::new();
    let mut fbctx = FunctionBuilderContext::new();
    let mut bytes = 0usize;
    for i in 0..unit.funcs.len() {
        ctx.clear();
        ctx.func.signature = sigs[i].clone();
        let callees: Vec<_> = ids.iter().map(|id| m.declare_func_in_func(*id, &mut ctx.func)).collect();
        let reads = if lower::has_boxed(unit, i, &plans[i]) {
            // No ampliar la tabla de importaciones de los bucles sin índices enteros.
            let index_int = if lower::has_int_index(unit, i, &plans[i]) {
                let id = match jit.index_int {
                    Some(id) => id,
                    None => {
                        let mut sig = m.make_signature();
                        sig.params.extend([AbiParam::new(I64); 3]);
                        sig.returns.push(AbiParam::new(I64));
                        let id = m.declare_function("synsema_jit_index_int", Linkage::Import, &sig).ok()?;
                        jit.index_int = Some(id);
                        id
                    }
                };
                Some(m.declare_func_in_func(id, &mut ctx.func))
            } else {
                None
            };
            let r = jit.reads.map(|id| m.declare_func_in_func(id, &mut ctx.func));
            Some(lower::Reads { index: r[0], prop: r[1], list_body: r[2], list_elem: r[3], truthy: r[4], length: r[5], get: r[6], konst: r[7], index_int })
        } else {
            None
        };
        // Una unidad sin llamadas al host no necesita el adaptador de temporales.
        let foreign = lower::has_foreign(unit, i);
        let writes = if lower::has_writes(unit, i) {
            let append_owned = if foreign {
                let id = match jit.append_owned {
                    Some(id) => id,
                    None => {
                        let mut sig = m.make_signature();
                        sig.params.extend((0..7).map(|_| AbiParam::new(I64)));
                        sig.returns.push(AbiParam::new(I64));
                        let id = m.declare_function("synsema_jit_append_owned", Linkage::Import, &sig).ok()?;
                        jit.append_owned = Some(id);
                        id
                    }
                };
                Some(m.declare_func_in_func(id, &mut ctx.func))
            } else {
                None
            };
            let w = jit.writes.map(|id| m.declare_func_in_func(id, &mut ctx.func));
            Some(lower::Writes { home: w[0], home_local: w[1], path_root: w[2], path_step: w[3], path_set: w[4], append: w[5], append_owned })
        } else {
            None
        };
        let host = foreign.then(|| {
            let x = jit.host.map(|id| m.declare_func_in_func(id, &mut ctx.func));
            lower::HostFns { exec: x[0], home: x[1] }
        });
        let h = lower::Helpers { deopt: m.declare_func_in_func(jit.deopt, &mut ctx.func), reads, writes, host };
        if lower::build(unit, i, &mut plans, &mut ctx.func, &mut fbctx, &callees, h, m.target_config()).is_none() {
            return rejected("lower");
        }
        if !lower::check_memory(&ctx.func, false) || !lower::check_pointers(&ctx.func, &h, &plans[i].ptr_params, &plans[i].ptr_slots, &plans[i].exec_ptr_slots) {
            return rejected("safety_check");
        }
        m.define_function(ids[i], &mut ctx).ok()?;
        bytes += ctx.compiled_code().map_or(0, |c| c.code_info().total_size as usize);
    }
    ctx.clear();
    ctx.func.signature = esig;
    let f0 = m.declare_func_in_func(ids[0], &mut ctx.func);
    let nargs = plans[0].nargs(&unit.funcs[0]);
    lower::build_entry(&mut ctx.func, &mut fbctx, f0, nargs, m.target_config());
    if !lower::check_memory(&ctx.func, true) {
        return rejected("entry_check");
    }
    m.define_function(entry, &mut ctx).ok()?;
    bytes += ctx.compiled_code().map_or(0, |c| c.code_info().total_size as usize);
    m.finalize_definitions().ok()?;
    jit.bytes += bytes;
    #[cfg(feature = "perf-diagnostics")]
    native_tier::diagnostics::record_code_bytes(bytes);
    let inputs = std::mem::take(&mut plans[0].inputs);
    let homes = std::mem::take(&mut plans[0].homes);
    let exec_sites = std::mem::take(&mut plans[0].exec_sites);
    Some(abi::Compiled {
        entry: m.get_finalized_function(entry),
        nparams: nargs,
        ret: plans[0].ret,
        inputs,
        points: plans.into_iter().map(|p| p.points).collect(),
        sites: unit.sites.iter().map(native_tier::SiteIc::new).collect(),
        homes,
        exec_sites,
    })
}

/// El nivel nativo con Cranelift.
struct Tier;

impl NativeTier for Tier {
    fn compile(&self, unit: &NUnit) -> Option<Box<dyn NativeCode>> {
        JIT.with(|cell| {
            let mut slot = cell.borrow_mut();
            let jit = slot.get_or_insert_with(new_jit).as_mut()?;
            let c = compile_in(jit, unit)?;
            Some(Box::new(c) as Box<dyn NativeCode>)
        })
    }
}

static TIER: Tier = Tier;

/// Instala el nivel nativo para todo el proceso (x86-64 y aarch64; en otras plataformas, nada).
pub fn install() {
    if cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        native_tier::install(&TIER);
    }
}
