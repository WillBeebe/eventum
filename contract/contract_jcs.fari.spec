generator json_ints
    kind int_range
    output Int64
    min_int -1000
    max_int 1000
end

property utf16_antisymmetry_int
    forall x: Int64 from json_ints
    invariant int_roundtrip_jcs(x)
    max_cases 16
    shrink_max_steps 4
end

scenario jcs_rfc8785_checks
    entry canon_json_default_ok
    seed 42
    event at 0ms call "{\"b\":1,\"a\":2}"
    assert sort_simple canon_matches("{\"b\":1,\"a\":2}", "{\"a\":2,\"b\":1}") == true
    assert neg_zero canon_matches("{\"n\":-0}", "{\"n\":0}") == true
    assert no_dup canon_json_default_ok("{\"a\":1,\"a\":2}") == false
    assert no_dup_esc canon_json_default_ok("{\"a\":1,\"\\u0061\":2}") == false
    assert no_float canon_json_default_ok("{\"n\":1.0}") == false
    assert no_lead_zero canon_json_default_ok("{\"n\":01}") == false
    assert no_trailing canon_json_default_ok("{\"a\":1}{}") == false
    assert no_lone_surr canon_json_default_ok("{\"s\":\"\\ud800\"}") == false
    assert utf16_order utf16_before("😀", "דּ") == true
end
