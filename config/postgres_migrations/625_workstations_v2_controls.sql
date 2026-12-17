begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstations_v2_controls625'));

do $preflight$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not pg_has_role(session_user,'adlog_user','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=624 and name='cold_idx_and_domain_cache')
       or exists(select 1 from public.schema_migrations where version>=625)
       or to_regclass('public.workstation_unwanted_software_categories625') is not null
       or to_regclass('public.workstation_unwanted_software_exceptions625') is not null
       or to_regclass('public.workstation_folder_audit_targets625') is not null then
        raise exception 'workstations_v2_controls625_preflight' using errcode='55000';
    end if;
end $preflight$;

set local role adlog_storage_owner;

create table public.workstation_unwanted_software_categories625 (
    category_id text primary key,
    display_name_en text not null,
    display_name_ru text not null,
    severity text not null check (severity in ('critical','high','medium','low')),
    enabled boolean not null default true,
    action_mode text not null default 'forbidden',
    patterns jsonb not null default '[]'::jsonb check (jsonb_typeof(patterns)='array'),
    sort_order int not null default 0,
    updated_at timestamptz not null default now(),
    updated_by text
);

insert into public.workstation_unwanted_software_categories625
    (category_id, display_name_en, display_name_ru, severity, enabled, action_mode, patterns, sort_order, updated_by)
values
    ('rmm',
     'Remote Access (RMM)',
     'Удалённый доступ (RMM)',
     'high', true, 'forbidden',
     '["AnyDesk","RustDesk","TeamViewer","Ammyy Admin","AeroAdmin","ScreenConnect","DWService"]'::jsonb,
     1, 'migration:625'),
    ('tunnels',
     'Tunnels, Proxies & Network Bypass',
     'Туннели, прокси и обход сети',
     'critical', true, 'forbidden',
     '["ngrok","frp","cloudflared","Tor Browser","Psiphon","SoftEther VPN","Tailscale"]'::jsonb,
     2, 'migration:625'),
    ('offensive',
     'Security Tools, Dumpers & Scanners',
     'Утилиты ИБ, дамперы и сканеры',
     'critical', true, 'forbidden',
     '["Mimikatz","SharpHound","Rubeus","LaZagne","Nmap","Masscan","Process Hacker","PCHunter"]'::jsonb,
     3, 'migration:625'),
    ('ai',
     'AI Clients, Local LLMs & Agents (Shadow AI)',
     'ИИ-клиенты, локальные LLM и агенты (Shadow AI)',
     'high', true, 'forbidden',
     '["ChatGPT Desktop","Claude Desktop","Ollama","LM Studio","Cursor","Windsurf","Jan","GPT4All","DeepSeek Desktop"]'::jsonb,
     4, 'migration:625'),
    ('cloud',
     'Personal Cloud & Messengers (DLP)',
     'Личные облака и мессенджеры (DLP)',
     'medium', true, 'forbidden',
     '["MegaSync","Dropbox","rclone","Telegram Portable","Google Drive"]'::jsonb,
     5, 'migration:625'),
    ('p2p',
     'Torrents & Miners',
     'Торренты и майнеры',
     'high', true, 'forbidden',
     '["uTorrent","qBittorrent","BitTorrent","XMRig","NiceHash"]'::jsonb,
     6, 'migration:625'),
    ('unsigned_user',
     'Unsigned User-Profile Software (AppData / Temp)',
     'Неподписанное ПО в профиле (AppData / Temp)',
     'high', true, 'forbidden',
     '["*\\AppData\\*","*\\Temp\\*.exe"]'::jsonb,
     7, 'migration:625');

create table public.workstation_unwanted_software_exceptions625 (
    exception_id uuid primary key default gen_random_uuid(),
    station_key text not null,
    category_id text not null references public.workstation_unwanted_software_categories625(category_id) on delete cascade,
    pattern text not null,
    reason text not null default '',
    created_at timestamptz not null default now(),
    created_by text not null,
    unique(station_key, category_id, pattern)
);

create index workstation_unwanted_software_exceptions625_lookup
    on public.workstation_unwanted_software_exceptions625 (category_id, station_key);

create table public.workstation_folder_audit_targets625 (
    target_id uuid primary key default gen_random_uuid(),
    agent_id uuid,
    station_key text not null,
    domain_id bigint,
    local_path text not null,
    recursive boolean not null default true,
    audit_read boolean not null default false,
    audit_write_delete boolean not null default true,
    audit_permissions boolean not null default true,
    audit_denials boolean not null default true,
    status text not null default 'pending',
    status_detail text not null default '',
    created_at timestamptz not null default now(),
    created_by text not null,
    updated_at timestamptz not null default now(),
    revoked_at timestamptz,
    revoked_by text
);

create unique index workstation_folder_audit_targets625_active_path
    on public.workstation_folder_audit_targets625 (station_key, lower(local_path))
    where revoked_at is null;

create index workstation_folder_audit_targets625_agent_active
    on public.workstation_folder_audit_targets625 (agent_id, created_at)
    where revoked_at is null and agent_id is not null;

revoke all on public.workstation_unwanted_software_categories625,
    public.workstation_unwanted_software_exceptions625,
    public.workstation_folder_audit_targets625 from public;

grant select, insert, update, delete on
    public.workstation_unwanted_software_categories625,
    public.workstation_unwanted_software_exceptions625,
    public.workstation_folder_audit_targets625 to adlog_user;

reset role;
insert into public.schema_migrations(version,name) values(625,'workstations_v2_controls');
commit;
