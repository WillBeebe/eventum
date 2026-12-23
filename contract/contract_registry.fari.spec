generator sample_ids
    kind utf8
    output Utf8
    min_len 1
    max_len 16
end

property self_cycle_always_rejected
    forall id: Utf8 from sample_ids
    invariant dag_has_no_self_cycle(id) == true
    max_cases 24
    shrink_max_steps 8
end

scenario registry_validation_checks
    entry dag_has_no_self_cycle
    seed 42
    event at 0ms call "a"
    assert valid_event event_envelope_ok("eventum.event/v1", "demo", "builds", "b42", "build.accepted", "2030-01-01T09:00:00Z") == true
    assert bad_schema event_envelope_ok("eventum.event/v2", "demo", "builds", "b42", "build.accepted", "2030-01-01T09:00:00Z") == false
    assert bad_topic event_envelope_ok("eventum.event/v1", "demo", "builds", "b42", "Build.Accepted", "2030-01-01T09:00:00Z") == false
    assert bad_ts event_envelope_ok("eventum.event/v1", "demo", "builds", "b42", "build.accepted", "2030-01-01T09:00:00+00:00") == false
    assert dag_cycle dag_two_cycle_rejected("a", "b") == true
    assert dag_ok dag_diamond_ok("a", "b") == true
end
