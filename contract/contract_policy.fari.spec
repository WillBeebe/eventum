generator misfire_counts
    kind int_range
    output Int64
    min_int 0
    max_int 250
end

property catch_up_respects_cap
    forall missed: Int64 from misfire_counts
    invariant misfire_dispatch_count("catch_up", missed, 100) <= 100
    max_cases 32
    shrink_max_steps 8
end

scenario policy_core_checks
    entry id_is_valid
    seed 42
    event at 0ms call "build-42"
    assert valid_id id_is_valid("build-42") == true
    assert invalid_id_slash id_is_valid("bad/id") == false
    assert valid_topic topic_is_valid("build.accepted") == true
    assert bad_topic_upper topic_is_valid("Build.Accepted") == false
    assert reserved_topic is_reserved_topic("eventum.health") == true
    assert cron_ok cron_is_valid("0 9 * * *") == true
    assert cron_dom_dow cron_is_valid("0 9 1 * 1") == false
    assert utc_epoch utc_unix_secs("1970-01-01T00:00:00Z") == 0
    assert utc_non_z utc_is_valid("2030-01-01T09:00:00+00:00") == false
    assert wf_term is_terminal_workflow_status("succeeded") == true
    assert wf_transition_ok can_transition_workflow("ready", "running") == true
    assert wf_transition_block can_transition_workflow("succeeded", "running") == false
    assert wf_uncertain_nonterm is_terminal_workflow_status("uncertain") == false
    assert wf_uncertain_recover can_transition_workflow("uncertain", "succeeded") == true
    assert fresh_revoked_quar eval_fresh_quarantine_required(true, true, false, false, false) == true
    assert fresh_expired_stale eval_fresh_is_stale(true, false, false, true, false) == true
    assert err_retry error_is_retryable("transient") == true
end
