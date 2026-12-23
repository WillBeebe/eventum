generator hops
    kind int_range
    output Int64
    min_int 0
    max_int 32
end

property valid_trace_kind_invariant
    forall h: Int64 from hops
    invariant h <= 32
    max_cases 16
    shrink_max_steps 4
end

scenario scenarios_trace_checks
    entry trace_kind_valid
    seed 42
    event at 0ms call "ingress"
    assert tr_ingress trace_kind_valid("ingress") == true
    assert tr_bad trace_kind_valid("bogus") == false
    assert fh_ok fixture_handle_ok("lint:1") == true
    assert fh_zero fixture_handle_ok("lint:0") == false
    assert ref_ok bounded_ref_ok("art-42") == true
    assert ref_empty bounded_ref_ok("") == false
end
