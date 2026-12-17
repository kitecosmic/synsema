//! set_reference_mode changes process-wide state. Keep this differential
//! test in its own process so parallel native tests can still enter the JIT.
use synsema_core::interpreter::run_source;
use synsema_core::native_tier;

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
