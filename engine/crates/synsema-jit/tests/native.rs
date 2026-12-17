//! El nivel nativo corre de verdad y respeta lo observable que el oráculo diferencial no puede
//! comparar (la cancelación llega en un momento que no es determinista). Que dé exactamente lo
//! mismo que la referencia lo prueban el oráculo (synsema-runtime) y `fuzz.rs`.

use std::time::{Duration, Instant};

use synsema_core::interpreter::{run_source, Control, Interpreter};
use synsema_core::native_tier;
use synsema_core::parser::parse_source;

#[test]
fn literal_task_calls_keep_results_and_step_counts() {
    synsema_jit::install();
    let source = concat!(
        "task one()\n    give 1\n",
        "task half()\n    give 0.5\n",
        "let total be 0.0\n",
        "each i in range(0, 20000)\n",
        "    set total to total + one() + half()\n",
        "print(total, steps())\n",
    );
    synsema_core::interpreter::set_reference_mode(true);
    let expected = run_source(source, "literal_calls.syn");
    synsema_core::interpreter::set_reference_mode(false);
    let before = native_tier::stats();
    let actual = run_source(source, "literal_calls.syn");
    assert!(expected.success && actual.success, "{:?} {:?}", expected.errors, actual.errors);
    assert_eq!(actual.output, expected.output);
    assert!(native_tier::stats().osr > before.osr);
}

#[test]
fn power_of_two_modulo_keeps_floor_semantics() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        concat!(
            "let total be 0\n",
            "each i in range(0, 65536)\n",
            "    let x be i - 32768\n",
            "    set total to total + x % 256 + x % 1\n",
            "print(total)\n",
        ),
        "mod_floor.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["8355840"]);
    assert!(native_tier::stats().osr > before.osr);
}

#[test]
fn power_of_two_modulo_exits_before_a_big_dividend() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        concat!(
            "let xs be [0, -1, -257, 256, -9223372036854775808]\n",
            "let s be 0\n",
            "each i in range(0, 50000)\n",
            "    when i == 45000\n",
            "        set xs[0] to 9223372036854775811\n",
            "    set s to s + xs[i % 5] % 256\n",
            "print(s)\n",
        ),
        "mod_big.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["5103000"]);
    let after = native_tier::stats();
    assert!(after.osr > before.osr && after.deopts > before.deopts);
}

#[test]
fn integer_index_keeps_negative_offsets_and_exits_on_map_lookup() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        concat!(
            "let xs be [3, 7]\n",
            "let original be xs\n",
            "let total be 0\n",
            "each i in range(0, 50000)\n",
            "    when i == 45000\n",
            "        set xs to {\"-1\": 13, \"-2\": 17}\n",
            "    set total to total + xs[(i % 2) - 2]\n",
            "print(total, original[-1])\n",
        ),
        "index_int.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["300000 7"]);
    let after = native_tier::stats();
    assert!(after.osr > before.osr && after.deopts > before.deopts);
}

/// v0.6.63: las claves enteras de un mapa deben permanecer en el nivel nativo
/// y conservar su representación textual.
#[test]
fn integer_map_keys_stay_native_and_preserve_values() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        concat!(
            "let m be {}\n",
            "each i in range(0, 20000)\n",
            "    set m[i % 3] to get(m, i % 3, 0) + 1\n",
            "print(m[\"1\"], m[1], length(keys(m)))\n",
        ),
        "integer_map_keys.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["6667 6667 3"]);
    let after = native_tier::stats();
    assert!(after.osr > before.osr, "el bucle no entró al código nativo: {:?} → {:?}", before, after);
}

/// v0.6.63: la raíz de una escritura puede ser un parámetro de la task.
/// La primera escritura separa el cuerpo compartido y deja el valor del caller intacto.
#[test]
fn a_native_loop_writes_a_list_parameter_with_value_semantics() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        concat!(
            "task bump(xs, n)\n",
            "    each i in range(0, n)\n",
            "        set xs[0] to xs[0] + 1\n",
            "    give xs\n",
            "let original be [0, \"keep\"]\n",
            "let changed be bump(original, 20000)\n",
            "print(changed[0], original[0])\n",
        ),
        "list_param_native.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["20000 0"]);
    let after = native_tier::stats();
    assert!(after.osr > before.osr, "la escritura en el parámetro no entró al nivel nativo: {:?} → {:?}", before, after);
}

#[test]
fn a_native_loop_writes_a_map_parameter_with_value_semantics() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        concat!(
            "task count(m, n)\n",
            "    each i in range(0, n)\n",
            "        set m[i % 3] to get(m, i % 3, 0) + 1\n",
            "    give m\n",
            "let original be {\"0\": 4}\n",
            "let changed be count(original, 20000)\n",
            "print(changed[0], original[0], length(keys(changed)))\n",
        ),
        "map_param_native.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["6671 4 3"]);
    let after = native_tier::stats();
    assert!(after.osr > before.osr, "la escritura en el mapa parámetro no entró al nivel nativo: {:?} → {:?}", before, after);
}

#[test]
fn append_after_foreign_call_preserves_alias_and_spaced_division_allows_osr() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        concat!(
            "task box_item(i)\n",
            "    give [i]\n",
            "task build(xs, divisor)\n",
            "    each i in range(0, 2000)\n",
            "        set xs to append(xs, box_item(i))\n",
            "    give xs[1999][0] // divisor\n",
            "let original be [[42]]\n",
            "print(build(original, 2), length(original), original[0][0])\n",
        ),
        "foreign_append.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["999 1 42"]);
    let after = native_tier::stats();
    assert!(after.osr > before.osr && after.foreign > before.foreign, "{before:?} → {after:?}");
}

#[test]
fn append_keeps_a_snapshot_returned_by_the_foreign_call() {
    synsema_jit::install();
    let r = run_source(
        concat!(
            "task item(xs, i)\n",
            "    when i == 1500\n",
            "        give xs\n",
            "    give [i]\n",
            "task build()\n",
            "    let xs be []\n",
            "    each i in range(0, 2000)\n",
            "        set xs to append(xs, item(xs, i))\n",
            "    give xs\n",
            "let result be build()\n",
            "print(length(result), length(result[1500]), result[1500][1499][0])\n",
        ),
        "append_snapshot.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["2000 1500 1499"]);
}

#[test]
fn spaced_division_keeps_the_hint_for_unknown_names() {
    synsema_jit::install();
    let r = run_source("print(42 // missing_divisor)\n", "division_hint.syn");
    assert!(!r.success);
    assert!(r.errors.iter().any(|e| e.contains("comments in Synsema")), "{:?}", r.errors);
}

#[test]
fn exhausted_ranges_do_not_disable_later_long_invocations() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        concat!(
            "task walk(lo, hi, step)\n",
            "    let count be 0\n",
            "    each i in range(lo, hi, step)\n",
            "        set count to count + 1\n",
            "    give [count]\n",
            "let total be 0\n",
            "each k in range(0, 1200)\n",
            "    set total to total + walk(0, 1, 1)[0] + walk(1, 0, -1)[0]\n",
            "print(total, walk(0, 0, 1)[0], walk(5000, 0, -2)[0], walk(0, 5000, 2)[0])\n",
            "print(walk(9223372036854775806, 9223372036854775807, 2)[0])\n",
        ),
        "range_tail.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["2400 0 2500 2500", "1"]);
    assert!(native_tier::stats().osr > before.osr);
}

#[test]
fn a_native_loop_appends_to_a_list_parameter_with_value_semantics() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        concat!(
            "task grow(xs, n)\n",
            "    each i in range(0, n)\n",
            "        set xs to append(xs, i)\n",
            "    give xs\n",
            "let original be [0, \"keep\"]\n",
            "let changed be grow(original, 20000)\n",
            "print(length(changed), length(original), changed[20001])\n",
        ),
        "list_param_append_native.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["20002 2 19999"]);
    let after = native_tier::stats();
    assert!(after.osr > before.osr, "append sobre el parámetro no entró al nivel nativo: {:?} → {:?}", before, after);
}

/// v0.6.63: una local de la task sigue siendo la misma variable tras el `while` nativo.
#[test]
fn a_native_while_writes_a_task_local_list() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        concat!(
            "task count(n)\n",
            "    let xs be [0, \"keep\"]\n",
            "    let i be 0\n",
            "    while i < n\n",
            "        set xs[0] to xs[0] + 1\n",
            "        set i to i + 1\n",
            "    give xs\n",
            "let result be count(20000)\n",
            "print(result[0], result[1])\n",
        ),
        "list_local_while_native.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["20000 keep"]);
    let after = native_tier::stats();
    assert!(after.osr > before.osr, "la escritura en la local no entró al nivel nativo: {:?} → {:?}", before, after);
}

#[test]
fn a_hot_recursive_task_runs_native() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source("task fib(n)\n    when n < 2\n        give n\n    give fib(n - 1) + fib(n - 2)\nprint(fib(25))\n", "fib.syn");
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["75025"]);
    let after = native_tier::stats();
    assert!(after.units > before.units, "fib no se compiló");
    assert!(after.entries > before.entries, "fib no entró al código nativo");
}

/// Un `while` sin fin dentro de una task nativa: la cancelación lo corta, con el error de siempre.
#[test]
fn cancellation_stops_a_native_loop() {
    synsema_jit::install();
    // `spin` se llama pocas veces: que se compile en su segunda llamada.
    native_tier::set_eager(true);
    let src = "task spin(n)\n    let i be 0\n    while i < n\n        set i to i + 1\n    give i\n\
               let out be []\n\
               each n in [10, 20, 30, 40, 9223372036854775807]\n    let r be spin(n)\n    set out to append(out, r)\n\
               print(out)\n";
    let program = parse_source(src, "spin.syn").expect("parsea");
    let before = native_tier::stats();
    // Si la cancelación no cortara el bucle, el hilo no terminaría nunca: se espera con un tope.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            let mut interp = Interpreter::new();
            let token = interp.cancel_token();
            let canceller = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                token.cancel("deadline");
            });
            let start = Instant::now();
            let r = interp.execute(&program);
            canceller.join().unwrap();
            let _ = tx.send((
                r.err().map(|c| match c {
                    Control::Error(e) => e.to_string(),
                    _ => "otro control".to_string(),
                }),
                start.elapsed(),
            ));
        })
        .unwrap();
    let out = rx.recv_timeout(Duration::from_secs(20)).expect("la cancelación no cortó el bucle nativo en 20 s");
    let (err, took) = out;
    assert_eq!(err.as_deref(), Some("cancelled: deadline"), "el bucle nativo no se cortó con el error de la VM");
    assert!(took < Duration::from_secs(10), "la cancelación tardó {:?}", took);
    let after = native_tier::stats();
    assert!(after.entries > before.entries && after.deopts > before.deopts, "el bucle no corría en nativo: {:?} → {:?}", before, after);
}

/// F4.2: un bucle del nivel superior (globales) pasa a nativo a mitad de camino (OSR) y da lo
/// mismo; las globales vuelven a su lugar al salir.
#[test]
fn a_hot_top_level_loop_enters_native_midway() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source("let total be 0\nlet i be 0\nwhile i < 200000\n    set total to total + i % 7\n    set i to i + 1\nprint(total)\nprint(i)\n", "loop.syn");
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["599994", "200000"]);
    let after = native_tier::stats();
    assert!(after.osr > before.osr, "el bucle no entró al código nativo");
}

/// F4.2: un `while true` del nivel superior corriendo en nativo (OSR): la cancelación lo corta con
/// el error de la VM (si no lo cortara, el hilo no terminaría: se espera con un tope).
#[test]
fn cancellation_stops_a_native_top_level_loop() {
    synsema_jit::install();
    let program = parse_source("let n be 0\nwhile true\n    set n to n + 1\nprint(n)\n", "forever.syn").expect("parsea");
    let before = native_tier::stats();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            let mut interp = Interpreter::new();
            let token = interp.cancel_token();
            let canceller = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                token.cancel("deadline");
            });
            let r = interp.execute(&program);
            canceller.join().unwrap();
            let _ = tx.send(r.err().map(|c| match c {
                Control::Error(e) => e.to_string(),
                _ => "otro control".to_string(),
            }));
        })
        .unwrap();
    let err = rx.recv_timeout(Duration::from_secs(20)).expect("la cancelación no cortó el bucle nativo en 20 s");
    assert_eq!(err.as_deref(), Some("cancelled: deadline"));
    let after = native_tier::stats();
    assert!(after.osr > before.osr, "el bucle no corría en nativo: {:?} → {:?}", before, after);
}

/// F4.2b: un `each` sobre `range` del nivel superior pasa a nativo a mitad de camino, con el
/// iterador perezoso en el código nativo.
#[test]
fn a_hot_each_over_range_enters_native_midway() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source("let total be 0\neach i in range(0, 200000)\n    set total to total + i % 7\nprint(total)\n", "each.syn");
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["599994"]);
    let after = native_tier::stats();
    assert!(after.osr > before.osr, "el each no entró al código nativo");
}

/// F4.7a: un bucle del nivel superior con floats pasa a nativo a mitad de camino (antes el `Float`
/// lo dejaba en la VM) y da lo mismo, `-0.0` incluido.
#[test]
fn a_hot_float_loop_enters_native_midway() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        "let s be 0.0\nlet z be 0.0\neach i in range(0, 200000)\n    set s to s + i / 4 - 0.5\n    set z to -(z * 1.0)\nprint(s)\nprint(z)\n",
        "floats.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["4999875000.0", "0.0"]);
    let after = native_tier::stats();
    assert!(after.osr > before.osr, "el bucle con floats no entró al código nativo");
}

/// F4.7a: una task con parámetros `Float` entra al código nativo por `CallNative`.
#[test]
fn a_hot_float_task_runs_native() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        "task area(w, h)\n    give w * h * 0.5\nlet t be 0.0\neach i in range(0, 5000)\n    set t to t + area(i * 1.0, 2.0)\nprint(t)\n",
        "area.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["12497500.0"]);
    let after = native_tier::stats();
    assert!(after.units > before.units, "la task con floats no se compiló");
}

/// F4.7b: un `each` sobre una lista del nivel superior, con lecturas de un mapa por forma, pasa a
/// nativo a mitad de camino y da lo mismo.
#[test]
fn a_hot_each_over_a_list_enters_native_midway() {
    synsema_jit::install();
    let before = native_tier::stats();
    let r = run_source(
        "let xs be range(0, 200000)\nlet m be {\"k\": 2, \"f\": 0.5}\nlet s be 0\nlet f be 0.0\neach x in xs\n    set s to s + x % 7 * m.k\n    set f to f + m[\"f\"]\nprint(s)\nprint(f)\n",
        "each_list.syn",
    );
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output, vec!["1199988", "100000.0"]);
    let after = native_tier::stats();
    assert!(after.osr > before.osr, "el each sobre la lista no entró al código nativo");
}

/// F4.7b: un bucle nativo sin fin que lee una lista y un mapa: la cancelación lo corta con el error
/// de la VM (si no, el hilo no terminaría: se espera con un tope).
#[test]
fn cancellation_stops_a_native_loop_reading_data() {
    synsema_jit::install();
    let program = parse_source(
        "let xs be [1, 2, 3, 4]\nlet m be {\"a\": 1}\nlet n be 0\nwhile true\n    set n to n + xs[n % 4] + m.a\nprint(n)\n",
        "forever_data.syn",
    )
    .expect("parsea");
    let before = native_tier::stats();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            let mut interp = Interpreter::new();
            let token = interp.cancel_token();
            let canceller = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                token.cancel("deadline");
            });
            let r = interp.execute(&program);
            canceller.join().unwrap();
            let _ = tx.send(r.err().map(|c| match c {
                Control::Error(e) => e.to_string(),
                _ => "otro control".to_string(),
            }));
        })
        .unwrap();
    let err = rx.recv_timeout(Duration::from_secs(20)).expect("la cancelación no cortó el bucle nativo en 20 s");
    assert_eq!(err.as_deref(), Some("cancelled: deadline"));
    let after = native_tier::stats();
    assert!(after.osr > before.osr, "el bucle no corría en nativo: {:?} → {:?}", before, after);
}

/// v0.6.55 (R4): un array no es verdadero ni falso. Un bucle nativo que pregunta la verdad de
/// valores con caja (`when v`, `not v`, `v and …`) sale a la VM cuando le toca un array, y la VM da
/// el error con el texto de cada sitio (el de la referencia).
#[test]
fn a_native_condition_on_an_array_exits_with_the_vm_error() {
    synsema_jit::install();
    let cases = [
        ("when v\n        set n to n + 1", "an array is not true or false — some(m) / every(m) for a mask, length(a) > 0 for \"not empty\""),
        ("when not v\n        set n to n + 1", "not needs true or false, got a mask — negate a mask with logical_not(m)"),
        ("when v and i > 0\n        set n to n + 1", "and needs true or false, got a mask — combine masks with logical_and(m1, m2)"),
        ("when i < 0 or v\n        set n to n + 1", "or needs true or false, got a mask — combine masks with logical_or(m1, m2)"),
    ];
    for (body, want) in cases {
        let src = format!(
            "let vals be [[1], [], \"s\", \"\", 3, 0, array([1, 5]) > 2]\nlet n be 0\neach i in range(0, 300000)\n    let k be i % 6\n    when i == 299999\n        set k to 6\n    let v be vals[k]\n    {}\nprint(n)\n",
            body
        );
        let before = native_tier::stats();
        let r = run_source(&src, "truth.syn");
        let after = native_tier::stats();
        assert!(!r.success, "tenía que fallar:\n{}", src);
        assert!(r.errors.iter().any(|e| e.contains(want)), "{:?}\n{}", r.errors, src);
        assert!(after.osr > before.osr, "el bucle no entró al código nativo:\n{}", src);
        assert!(after.deopts > before.deopts, "el bucle no salió a la VM:\n{}", src);
    }
}

/// v0.6.55 (R5, N4 de la auditoría): `set` sobre arrays en un bucle que entra al código nativo
/// (que sale a la VM en el paso del array): escribe en el lugar y no toca a los alias.
#[test]
fn a_native_loop_writes_arrays_with_value_semantics() {
    synsema_jit::install();
    let src = "let z be zeros(1000)\nlet snap be z\nlet T be zeros([2, 3, 4])\nlet xs be [array([1, 2]), array([3, 4])]\nlet ys be xs\nlet M be zeros([10, 10])\n\
        each i in range(0, 200000)\n    set z[i % 1000] to i\n    set T[i % 2][i % 3][i % 4] to i\n    set xs[1][0] to i\n    set M[i % 10][(i + 1) % 10] to M[i % 10][(i + 1) % 10] + 1\n\
        print(sum(snap))\nprint(z[999])\nprint(T[1][2][3])\nprint(xs[1][0])\nprint(ys)\nprint(sum(M))\n";
    let before = native_tier::stats();
    let r = run_source(src, "set.syn");
    let after = native_tier::stats();
    assert!(r.success, "{:?}", r.errors);
    assert_eq!(r.output.join("\n"), "0.0\n199999.0\n199991.0\n199999.0\n[[1, 2], [3, 4]]\n200000.0");
    assert!(after.osr > before.osr, "el bucle no entró al código nativo");
}

/// v0.6.58 (B-r5-1): una task recursiva con muchos locales vivos a través de la llamada tiene un
/// frame nativo de más de 4 KB. Sin el sondeo de pila de Cranelift, en Windows saltaba la página de
/// guarda y el proceso moría con 0xC0000005 al recursar nativo (~1000 llamadas).
#[test]
fn a_native_recursion_with_a_big_frame_does_not_skip_the_guard_page() {
    synsema_jit::install();
    for (locals, n) in [(100, 1200), (1000, 2999)] {
        let mut s = String::from("task h(n)\n    when n == 0\n        give 0\n");
        for i in 0..locals {
            s.push_str(&format!("    let v{i} be n + {i}\n"));
        }
        s.push_str("    let r be h(n - 1) + 1\n    let t be 0\n");
        for i in 0..locals {
            s.push_str(&format!("    set t to t + v{i}\n"));
        }
        s.push_str(&format!("    give r + t - t\nprint(h({n}))\n"));
        let before = native_tier::stats();
        let r = run_source(&s, "lets.syn");
        assert!(r.success, "{locals} locales × {n}: {:?}", r.errors);
        assert_eq!(r.output, vec![n.to_string()], "{locals} locales × {n}");
        assert!(native_tier::stats().entries > before.entries, "{locals} locales: no entró al código nativo");
    }
}

/// v0.6.58 (ronda 6): los búferes de las llamadas ajenas (lo que corre la VM desde el código nativo)
/// los comparten todos los sitios, del tamaño del más grande. Uno por sitio hacía el frame
/// proporcional a sitios × valores vivos (~2 MB con 1000 sitios y 80 valores: un bucle así en una ruta
/// de `serve`, con ~30 000 sitios, pasaba los 64 MB). Lo compartido da lo mismo, en nativo.
#[test]
fn many_foreign_calls_share_their_buffers_in_the_native_frame() {
    synsema_jit::install();
    native_tier::set_eager(true);
    let (locals, sites, iters) = (80, 1000, 3);
    let mut s = String::from("let t be 0
");
    s.push_str(&format!("each i in range({iters})
"));
    for k in 0..locals {
        s.push_str(&format!("    let v{k} be upper(text({k}))
"));
    }
    for k in 0..sites {
        let v = k % locals;
        s.push_str(&format!("    set v{v} to upper(v{v})
"));
    }
    for k in 0..locals {
        s.push_str(&format!("    set t to t + length(v{k}) * {}
", k + 1));
    }
    // (Cada valor vivo pesa distinto en el total: un búfer mal leído lo cambia.)
    let s = s + "print(t)
";
    let before = native_tier::stats();
    let r = run_source(&s, "sites.syn");
    assert!(r.success, "{:?}", r.errors);
    let want = iters * (0..locals).map(|k| k.to_string().len() * (k + 1)).sum::<usize>();
    assert_eq!(r.output, vec![want.to_string()]);
    assert!(native_tier::stats().osr > before.osr, "el bucle no entró al código nativo");
}
