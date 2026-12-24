generator g_depth
    kind int_range
    output Int64
    min_int -4
    max_int 24
end

property depth_bounds
    forall d: Int64 from g_depth
    invariant spec_depth_check(d)
    max_cases 24
    shrink_max_steps 4
end

scenario tad_core_checks
    entry valid_capability
    seed 42
    event at 0ms call "publish"
    assert cap_ok valid_capability("publish") == true
    assert cap_bad valid_capability("sudo") == false
    assert res_src is_reserved_source("eventum.authority") == true
    assert feb29 spec_cron_feb29_count() == 2
    assert both_days spec_cron_reject_both_days() == true
    assert catchup spec_misfire_catchup_count() == 3
    assert rr_ok spec_rr_order_ok() == true
    assert authz_forged spec_authz_denies_forged_reserved() == true
    assert timers_b5 spec_timers_b5_ok() == true
end
