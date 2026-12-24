generator attempt_counts
    kind int_range
    output Int64
    min_int 1
    max_int 10
end

property backoff_bounded_30_to_300
    forall a: Int64 from attempt_counts
    invariant bridge_backoff_sec(a) >= 30 && bridge_backoff_sec(a) <= 300
    max_cases 10
    shrink_max_steps 4
end

scenario treewatch_core_checks
    entry bridge_backoff_sec
    seed 42
    event at 0ms call 1
    assert backoff_1 bridge_backoff_sec(1) == 30
    assert backoff_2 bridge_backoff_sec(2) == 120
    assert backoff_3 bridge_backoff_sec(3) == 300
    assert backoff_4 bridge_backoff_sec(4) == 300
    assert state_ok is_valid_bridge_state("unavailable") == true
    assert state_bad is_valid_bridge_state("https://evil.example") == false
    assert needs_unavail bridge_needs_reconnect("unavailable", 2, 0) == true
    assert needs_zero_peers_active bridge_needs_reconnect("healthy", 0, 1) == true
    assert idle_zero_peers_inactive bridge_needs_reconnect("healthy", 0, 0) == false
    assert edge_verified is_verified_child_edge(true, 1, true, true, false, true) == true
    assert edge_unverified is_verified_child_edge(false, 1, true, true, false, true) == false
    assert edge_depth_zero is_verified_child_edge(true, 0, true, true, false, true) == false
    assert edge_parent_mismatch is_verified_child_edge(true, 1, true, true, false, false) == false
end
