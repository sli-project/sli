
    left join problem_queue_scenario_keys443 scenario
        on scenario.scenario_key=findings.scenario_key
    cross join lateral (
        select case
            when findings.rule_code='semantic.qw.file-ransom'
                then jsonb_build_array('finding',findings.id)::text
            when scenario.rule_code=findings.rule_code
                then coalesce(scenario.cohort,jsonb_build_array('finding',findings.id)::text)
            else findings.object_key
        end as key
    ) cohort
