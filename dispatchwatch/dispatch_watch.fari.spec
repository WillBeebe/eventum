generator attempt_numbers
    kind int_range
    output Int64
    min_int 1
    max_int 3
end

property backoff_is_positive_monotonic
    forall attempt: Int64 from attempt_numbers
    invariant backoff_seconds(30, attempt) >= 30
    max_cases 8
    shrink_max_steps 4
end

scenario dispatch_watch_core_checks
    entry is_valid_phase
    seed 42
    event at 0ms call "healthy"
    assert valid_phase_healthy is_valid_phase("healthy") == true
    assert valid_phase_dead_letter is_valid_phase("dead_letter") == true
    assert invalid_phase is_valid_phase("unknown") == false
    assert dead_letter_terminal can_transition_phase("dead_letter", "healthy") == false
    assert dead_letter_self can_transition_phase("dead_letter", "dead_letter") == true
    assert probing_to_escalated can_transition_phase("probing", "escalated") == true
    assert escalated_to_dead_letter can_transition_phase("escalated", "dead_letter") == true
    assert cas_stale_gen is_stale_cas(1u64, 5u64, 2u64, 0u64) == true
    assert cas_stale_epoch is_stale_cas(2u64, 1u64, 2u64, 2u64) == true
    assert cas_newer_epoch is_newer_cas(2u64, 3u64, 2u64, 2u64) == true
    assert unmatchable_at_60s threshold_satisfied("dispatch_unmatchable", 60) == false
    assert unmatchable_over_60s threshold_satisfied("dispatch_unmatchable", 61) == true
    assert paused_immediate threshold_satisfied("dispatch_paused", 0) == true
    assert remote_grace_29s threshold_satisfied("remote_lease_orphaned", 29) == false
    assert remote_grace_30s threshold_satisfied("remote_lease_orphaned", 30) == true
    assert local_lease_44s threshold_satisfied("local_lease_unstarted", 44) == false
    assert local_lease_45s threshold_satisfied("local_lease_unstarted", 45) == true
    assert held_idle_59s threshold_satisfied("held_frontier_idle", 59) == false
    assert held_idle_60s threshold_satisfied("held_frontier_idle", 60) == true
    assert held_skips_probe skips_probe("held_frontier_idle") == true
    assert local_does_not_skip_probe skips_probe("local_lease_unstarted") == false
    assert valid_reason_local is_valid_reason("local_lease_unstarted") == true
    assert valid_reason_held is_valid_reason("held_frontier_idle") == true
    assert backoff_attempt_1 backoff_seconds(30, 1) == 30
    assert backoff_attempt_2 backoff_seconds(30, 2) == 60
    assert backoff_attempt_3 backoff_seconds(30, 3) == 120
end
