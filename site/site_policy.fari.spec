generator rw_event_idx
    kind int_range
    output Int64
    min_int 0
    max_int 4
end

property safety_hold_invariant
    forall ev_idx: Int64 from rw_event_idx
    invariant safety_hold_sticky(ev_idx)
    max_cases 8
    shrink_max_steps 2
end

scenario eventum_site_boundaries
    entry review_state_label
    seed 42
    event at 0ms call "safety_hold"
    assert ok eventum_site_boundaries_ok() == true "ReviewWatch FSM transitions, snapshot resolution, non-ASCII, and 32-byte cap match"
end
