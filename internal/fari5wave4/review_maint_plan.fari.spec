generator g_att
    kind int_range
    output Int64
    min_int 0
    max_int 10
end

property retry_delay_bounds
    forall att: Int64 from g_att
    invariant spec_retry_delay_check(att)
    max_cases 16
    shrink_max_steps 4
end

scenario rmp_core_checks
    entry is_active_job_status
    seed 42
    event at 0ms call "running"
    assert job_run is_active_job_status("running") == true
    assert job_wait is_active_job_status("waiting_dependency") == true
    assert job_bad_wait is_active_job_status("waiting_dep") == false
    assert job_done is_active_job_status("completed") == false
    assert path_ov path_overlap("a/b", "a/b/c") == true
    assert path_disj path_overlap("a/b", "a/c") == false
    assert q_prop spec_quarantine_propagates() == 3
    assert dag_cyc spec_dag_cycle_detected() == true
    assert dag_waves spec_dag_waves_count() == 3
    assert probe_exh spec_probe_budget_exhausted() == true
    assert q_b5 spec_quorum_b5_ok() == true
end
