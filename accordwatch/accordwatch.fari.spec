scenario accordwatch_core_checks
    entry is_open_phase
    seed 42
    event at 0ms call "voting_open"
    assert open_prop is_open_phase("proposal_open") == true
    assert open_vote is_open_phase("voting_open") == true
    assert open_ready is_open_phase("ready_to_resolve") == true
    assert closed_res is_open_phase("resolved") == false
    assert thresh_prop stall_threshold_sec("proposal_open") == 180
    assert thresh_vote stall_threshold_sec("voting_open") == 300
    assert thresh_ready stall_threshold_sec("ready_to_resolve") == 60
    assert backoff_1 backoff_sec(1, false) == 60
    assert backoff_2 backoff_sec(2, false) == 180
    assert backoff_3 backoff_sec(3, true) == 600
    assert probe_local_ok is_local_probe_eligible("voting_open", false, true, true, false) == true
    assert probe_remote_no is_local_probe_eligible("voting_open", true, true, true, false) == false
    assert probe_incap_no is_local_probe_eligible("voting_open", false, false, true, false) == false
    assert probe_ready_no is_local_probe_eligible("ready_to_resolve", false, true, true, false) == false
    assert incap_vote is_incapable_pending_voter("voting_open", false, false) == true
    assert incap_ready is_incapable_pending_voter("ready_to_resolve", false, false) == false
end
