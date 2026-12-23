-- Read-only. Run under an authorized diagnostic role.
explain (analyze, buffers)
select l.password_finding418,l.entity_key,l.episode_key,h.episode_key,
    l.password_live519->>'first',h.password_state418->>'last_failure'
from public.semantic_identity_attack_episodes_v301 l
join public.semantic_identity_attack_episodes_v301 h using(scope_key,rule_id,entity_key)
join public.findings f on f.id=l.password_finding418
left join public.problem_campaigns444 c on c.finding_id=f.id
where l.rule_id='qw.password-spray' and l.password_state418 is null and l.password_live519 is not null
  and h.password_state418 is not null and f.status not in ('closed','false_positive')
  and case when h.password_state418 ? 'workstation' then
    (l.password_live519->>'first')::timestamptz <= (h.password_state418->>'last_failure')::timestamptz + interval '24 hours'
    and (h.password_state418->>'first')::timestamptz <= (l.password_live519->>'last_failure')::timestamptz + interval '24 hours'
  else (l.password_live519->>'first')::timestamptz < (h.password_state418->>'last_failure')::timestamptz + make_interval(secs=>c.quiet_seconds)
    and (h.password_state418->>'first')::timestamptz < (l.password_live519->>'last_failure')::timestamptz + make_interval(secs=>c.quiet_seconds) end;

select l.password_finding418,l.entity_key,l.episode_key,h.episode_key,
    l.password_live519->>'first',h.password_state418->>'last_failure'
from public.semantic_identity_attack_episodes_v301 l
join public.semantic_identity_attack_episodes_v301 h using(scope_key,rule_id,entity_key)
join public.findings f on f.id=l.password_finding418
left join public.problem_campaigns444 c on c.finding_id=f.id
where l.rule_id='qw.password-spray' and l.password_state418 is null and l.password_live519 is not null
  and h.password_state418 is not null and f.status not in ('closed','false_positive')
  and case when h.password_state418 ? 'workstation' then
    (l.password_live519->>'first')::timestamptz <= (h.password_state418->>'last_failure')::timestamptz + interval '24 hours'
    and (h.password_state418->>'first')::timestamptz <= (l.password_live519->>'last_failure')::timestamptz + interval '24 hours'
  else (l.password_live519->>'first')::timestamptz < (h.password_state418->>'last_failure')::timestamptz + make_interval(secs=>c.quiet_seconds)
    and (h.password_state418->>'first')::timestamptz < (l.password_live519->>'last_failure')::timestamptz + make_interval(secs=>c.quiet_seconds) end;

select count(distinct e.password_finding418) open_problems,
    sum((f.password_threshold_facts418->>'attempts')::bigint) filter (where e.episode=1) published_attempts
from (
    select password_finding418,row_number() over(partition by password_finding418 order by episode_key) episode
    from public.semantic_identity_attack_episodes_v301 where rule_id='qw.password-spray'
) e join public.findings f on f.id=e.password_finding418
where f.status not in ('closed','false_positive');

explain (analyze, buffers)
select time_created_utc,event_id from public.password_threshold_inputs573
where time_created_utc between now()-interval '25 hours' and now()
order by time_created_utc,event_id;

-- After migration 721.
explain (analyze, buffers)
select c.rule_id,c.cursor_id,p.event_id,p.time_created_utc
from public.password_threshold_live_checkpoints519 c
cross join lateral (
    select h.time_created_utc,h.event_id from public.password_threshold_inputs573 h
    where h.time_created_utc between coalesce(c.started_at,now())-interval '5 minutes' and now()
      and h.event_id>c.cursor_id and (c.rule_id='qw.password-spray' or not h.counted)
      and encode(sha256(convert_to(((h.method->'$origin')-'agent_id'-'log_source_id')::text,'UTF8')),'hex')=c.scope_key
    order by h.time_created_utc desc,h.event_id desc limit 8192
) p;
