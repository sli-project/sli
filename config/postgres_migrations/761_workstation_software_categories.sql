begin;
set local lock_timeout='5s';
select pg_advisory_xact_lock(hashtext('sli_workstation_software_categories761'));
do $$ begin
    if not pg_has_role(session_user,'adlog_storage_owner','MEMBER')
       or not exists(select 1 from public.schema_migrations where version=759 and name='password_first_pass')
       or not exists(select 1 from public.schema_migrations where version=760 and name='agent_dc_gap_list')
       or exists(select 1 from public.schema_migrations where version>=761) then
        raise exception 'workstation_software_categories761_preflight' using errcode='55000';
    end if;
end $$;
set local role adlog_storage_owner;

alter table public.workstation_unwanted_software_categories625
    add column version bigint not null default 1,
    add column severity_chosen boolean not null default false;

-- The 625 default was high. Legacy writes also recorded an actor for edits
-- to patterns or enabled alone, so high cannot distinguish a choice from the default.
update public.workstation_unwanted_software_categories625
set severity_chosen=true
where category_id='unsigned_user' and severity in ('low','medium','critical');

create table public.workstation_software_originals761 (
    category_id text primary key,
    display_name_en text not null,
    display_name_ru text not null,
    severity text not null check (severity in ('critical','high','medium','low')),
    severity_mode text not null check (severity_mode in ('fixed','automatic')),
    patterns jsonb not null check (jsonb_typeof(patterns)='array'),
    sort_order int not null,
    deleted_at timestamptz,
    deleted_by text
);
revoke all on public.workstation_software_originals761 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;
grant select, update(deleted_at,deleted_by) on public.workstation_software_originals761 to adlog_user;

-- Defaults are independent of local edits. Include the aliases from 658.
insert into public.workstation_software_originals761
    (category_id,display_name_en,display_name_ru,severity,severity_mode,patterns,sort_order)
values
    ('rmm','Remote access','Удалённый доступ','high','fixed',
     '["AnyDesk","RustDesk","TeamViewer","Ammyy Admin","AeroAdmin","ScreenConnect","DWService"]',1),
    ('tunnels','VPNs, proxies and tunnels','VPN, прокси и туннели','critical','fixed',
     '["ngrok","frp","cloudflared","Tor Browser","Psiphon","SoftEther VPN","Tailscale","Happ"]',2),
    ('offensive','Hacking and scanning tools','Программы для взлома и сканирования','critical','fixed',
     '["Mimikatz","SharpHound","Rubeus","LaZagne","Nmap","Masscan","Process Hacker","PCHunter"]',3),
    ('ai','AI programs','ИИ-программы','high','fixed',
     '["ChatGPT Desktop","Claude Desktop","Ollama","LM Studio","Cursor","Windsurf","Jan","GPT4All","DeepSeek Desktop","ChatGPT","Claude"]',4),
    ('cloud','Cloud storage and messengers','Облачные диски и мессенджеры','medium','fixed',
     '["MegaSync","Dropbox","rclone","Telegram Portable","Google Drive","Telegram Desktop"]',5),
    ('p2p','Torrents & Miners','Торренты и майнеры','high','fixed',
     '["uTorrent","qBittorrent","BitTorrent","XMRig","NiceHash"]',6),
    ('unsigned_user','Programs in user folders','Программы из папок пользователя','medium','automatic',
     '["*\\AppData\\*","*\\Temp\\*.exe"]',7);

update public.workstation_software_originals761 o
set deleted_at=statement_timestamp(), deleted_by='migration:761'
where not exists(select from public.workstation_unwanted_software_categories625 c where c.category_id=o.category_id);

-- Retain the exact pair replaced, including the alternative profile label.
create table public.workstation_software_names_restore761 as
select c.category_id,c.display_name_en,c.display_name_ru
from public.workstation_unwanted_software_categories625 c
join (values
    ('rmm','Remote Access (RMM)','Удалённый доступ (RMM)'),
    ('tunnels','Tunnels, Proxies & Network Bypass','Туннели, прокси и обход сети'),
    ('offensive','Security Tools, Dumpers & Scanners','Утилиты ИБ, дамперы и сканеры'),
    ('ai','AI Clients, Local LLMs & Agents (Shadow AI)','ИИ-клиенты, локальные LLM и агенты (Shadow AI)'),
    ('cloud','Personal Cloud & Messengers (DLP)','Личные облака и мессенджеры (DLP)'),
    ('unsigned_user','Unsigned User-Profile Software (AppData / Temp)','Неподписанное ПО в профиле (AppData / Temp)'),
    ('unsigned_user','Software in the user profile (AppData / Temp)','ПО в профиле пользователя (AppData / Temp)')
) as legacy(category_id,display_name_en,display_name_ru)
using(category_id,display_name_en,display_name_ru);
revoke all on public.workstation_software_names_restore761 from public,adlog_user,adlog_storage_worker,adlog_semantic_worker;

update public.workstation_unwanted_software_categories625 c
set display_name_en=o.display_name_en, display_name_ru=o.display_name_ru
from public.workstation_software_originals761 o
join public.workstation_software_names_restore761 using(category_id)
where c.category_id=o.category_id;

insert into public.schema_migrations(version,name) values(761,'workstation_software_categories');
reset role;
commit;
