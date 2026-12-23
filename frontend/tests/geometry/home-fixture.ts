import type { ReportResultDto } from '../../src/api/report-v2-types';
import type { Page } from '@playwright/test';
import { readFileSync } from 'node:fs';

const rules = {
  brute: 'password-brute-force', spray: 'password-spray', privilege: 'privileged-group-addition',
  dc_ops: 'security-log-cleared', kerberos: 'kerberoasting', agent: 'agent-tamper',
};
const stamp = (value: string) => `2026-12-${value.slice(0, 2)}T${value.slice(-5)}:00+07:00`;
export const privilegeCohort = ['rule-entity', 'semantic.qw.privileged-group-addition', 'a'.repeat(64), 'b'.repeat(64)];
const items = ([
  [10482,"brute","critical","Administrator","Успешный вход после подбора пароля","198.51.100.24 (внешний) · 39 040 отказов · успешных входов: 1","198.51.100.24",40,39041,4,"open","13.12, 04:12","13.12, 08:48"],
  [10479,"privilege","critical","i.petrova","Добавление учётной записи в Domain Admins","Инициатор: adm.sidorov · вне регламентного окна · после 14 отказов входа","LAB-DC01",0,2,2,"open","13.12, 07:31","13.12, 07:31"],
  [10474,"dc_ops","critical","LAB-DC02","Очищен журнал безопасности Security","Инициатор: adm.reserve · на контроллере LAB-DC02 · событие 1102","LAB-DC02",0,1,1,"work","13.12, 02:19","13.12, 02:19"],
  [10480,"brute","high","Administrator","Подбор пароля к одной учётной записи","198.51.100.77 (внешний) · 182 340 отказов · успешных входов: 0","198.51.100.77",64,182340,12,"open","11.12, 21:05","13.12, 08:50"],
  [10481,"spray","high","example.test","Перебор учётных записей с внешнего адреса","203.0.113.19 (внешний) · 131 учётная запись · успешных входов: 0","203.0.113.19",3,4812,6,"open","12.12, 18:11","13.12, 08:44"],
  [10478,"kerberos","high","d.morozov","Массовый запрос билетов служб (Kerberoasting)","27 билетов TGS с шифрованием RC4 за 4 минуты · источник: IT-WS-014","192.0.2.61",0,27,1,"open","13.12, 06:41","13.12, 06:45"],
  [10477,"dc_ops","high","LAB-DC01","Создана задача планировщика на контроллере домена","Задача \\UpdaterSync · запуск из C:\\Users\\Public\\sync.exe · инициатор: adm.sidorov","LAB-DC01",0,1,1,"open","13.12, 05:54","13.12, 05:54"],
  [10476,"brute","high","svc-sql","Подбор пароля к сервисной учётной записи","198.51.100.112 (внешний) · 8 934 отказа · успешных входов: 0","198.51.100.112",11,8934,3,"open","12.12, 23:10","13.12, 05:10"],
  [10475,"privilege","high","Default Domain Policy","Изменены права доступа (ACL) групповой политики","Default Domain Policy · добавлено право WriteDACL для Helpdesk · инициатор: adm.petrov","LAB-DC01",0,1,1,"work","13.12, 04:22","13.12, 04:22"],
  [10472,"dc_ops","high","LAB-DC02","Изменена политика аудита на контроллере","Отключён аудит отказов входа · событие 4719 · инициатор: adm.reserve","LAB-DC02",0,1,1,"work","13.12, 02:14","13.12, 02:14"],
  [10470,"brute","high","svc-backup","Подбор пароля к резервной учётной записи","203.0.113.44 (внешний) · 412 отказов · успешных входов: 0","203.0.113.44",2,412,2,"open","12.12, 22:15","13.12, 01:08"],
  [10468,"spray","high","LAB-DC01","Перебор учётных записей с внутреннего хоста","192.0.2.88 (внутренний) · 19 учётных записей · успешных входов: 0","192.0.2.88",0,94,2,"open","12.12, 16:20","12.12, 19:40"],
  [10466,"privilege","high","m.sokolova","Попытки входа под отключённой учётной записью","192.0.2.105 (внутренний) · 37 отказов (0xC0000072) · учётная запись отключена","192.0.2.105",0,37,1,"open","12.12, 16:05","12.12, 16:40"],
  [10465,"privilege","high","svc-backup","Сброшен пароль привилегированной учётной записи","Инициатор: adm.petrov · событие 4724 · учётная запись в Backup Operators","LAB-DC01",0,1,1,"open","12.12, 13:18","12.12, 13:18"],
  [10462,"privilege","medium","it.support","Добавление в группу Server Operators","Инициатор: adm.ivanov · событие 4728 · домен example.test","LAB-DC01",0,1,1,"open","12.12, 15:42","12.12, 15:42"],
  [10460,"agent","medium","LAB-DC01","Агент SLI остановлен или отключён","Компьютер: LAB-DC01","LAB-DC01",0,1,1,"open","12.12, 11:25","12.12, 11:25"],
  [10458,"privilege","low","svc-scan","Включён бессрочный пароль для учётной записи","Флаг PasswordNeverExpires установлен инициатором adm.hr · событие 4738","LAB-DC01",0,1,1,"open","12.12, 10:09","12.12, 10:09"],
] as const).map(([id, kind, severity, entity_text, title_text, what_happened, actor_text, extra, evidence_total, occurrence_count, state, first, last]) => ({
  id, severity, entity_text: id === 10479 ? null : entity_text, title_text, what_happened, actor_text, evidence_total, occurrence_count,
  queue_participant: id === 10479 ? entity_text : null,
  queue_group: id === 10479 ? 'Domain Admins' : null,
  queue_fact: id === 10479 ? 'Участник: i.petrova · Инициатор: adm.sidorov' : kind === 'agent' ? what_happened : null,
  queue_fact_at_utc: kind === 'agent' ? new Date(stamp(last)).toISOString() : null,
  rule_code: 'semantic.qw.' + rules[kind], status: state === 'work' ? 'active' : 'new',
  first_seen_utc: stamp(first), last_seen_utc: stamp(last), problem_cohort: id === 10479 ? privilegeCohort : occurrence_count > 1 ? ['finding', id] : null,
  queue_attack: kind === 'brute' || kind === 'spray' ? {
    addresses: [actor_text], address_count: id === 10468 ? 0 : extra + 1, event_count: evidence_total, successful_sign_in: id === 10482,
    successful_sign_in_count: id === 10482 ? 1 : 0, accounts: [entity_text],
  } : null,
}));

const context = {
  updated_at: stamp('13.12, 08:52'), since_previous_login: { from: stamp('12.12, 08:52'), new_count: 6, closed_count: 4,
    new_href: "/app/?queue_view=all", closed_href: "/app/?queue_view=resolved" },
  weak_spots: { total: 8, failed: [], href: '/app/report/ad.infrastructure', items: [
    ['Default Domain Policy', 'Минимальная длина пароля', '7 знаков', '≥ 14 знаков'],
    ['Default Domain Policy', 'Порог блокировки', 'Отключено (0)', 'От 1 до 5 попыток'],
    ['LAB-DC01', 'Требование подписывания LDAP', 'Не требуется', 'Требовать подпись'],
    ['DC Security Baseline', 'Расхождение версий AD / SYSVOL', '14 / 13', 'Версии совпадают'],
    ['Administrator', 'Пароль привилегированной учётки без срока действия', null, 'Срок задан'],
  ].map(([name, label, actual, expected], id) => ({ name, label, actual, expected, id: String(id),
    href: '/app/report/ad.infrastructure', report: 'ad.infrastructure', at: stamp('13.12, 08:15') })) },
  changes: { total: 11, href: '/app/report/security.events.chains', items: [
    { at: stamp('13.12, 08:45'), name: 'Password Policy', kind: 'password', field: 'password_min_length', before: '7', after: '14' },
    { at: stamp('13.12, 07:31'), name: 'Domain Admins', event_id: 4728, initiator: 'adm.sidorov', value: 'i.petrova' },
    { at: stamp('13.12, 04:22'), name: 'Default Domain Policy', event_id: 5136, initiator: 'adm.petrov', value: 'WriteDACL · Helpdesk' },
    { at: stamp('13.12, 02:14'), name: 'LAB-DC02', event_id: 4719, initiator: 'adm.reserve', before: 'Вкл', after: 'Откл' },
    { at: stamp('12.12, 15:42'), name: 'Server Operators', event_id: 4732, initiator: 'adm.ivanov', value: 'it.support' },
    { at: stamp('12.12, 13:18'), name: 'svc-backup', event_id: 4724, initiator: 'adm.petrov' },
  ] },
};
const trend = {
  top_objects: [
    { name: 'Administrator', count: 2, severity: 'critical', events: 221381 },
    { name: 'LAB-DC02', count: 2, severity: 'critical', events: 2 },
    { name: 'i.petrova', count: 1, severity: 'critical', events: 2 },
    { name: 'LAB-DC01', count: 3, severity: 'high', events: 96 },
  ],
  bucket: 'hour', from: stamp('12.12, 09:00'), to: stamp('13.12, 09:00'), kinds: [],
  items: [3,2,3,2,1,1,2,1,2,2,0,0,1,3,3,3,4,3,5,5,4,4,3,3].map((high, i) => ({
    at: new Date(Date.UTC(2026, 11, 12, 2 + i)).toISOString(), high, critical: 0, medium: 0, low: 0,
    kinds: {}, new_by_kind: {}, new_by_severity: { critical: 0, high, medium: 0, low: 0 },
  })),
};

const englishHeadlines: Record<number, string> = {
  10482: 'Successful sign-in after repeated password attempts',
  10479: 'User account added to Domain Admins',
  10474: 'Security log cleared on the domain controller',
  10480: 'Repeated password attempts against one account',
  10481: 'Multiple accounts targeted from an external address',
  10478: 'Large number of service ticket requests (Kerberoasting)',
  10477: 'Scheduled task created on the domain controller',
};

const sidebarDemoRows = [
  ...items,
  ...Array.from({ length: 38 }, (_, index) => ({
    ...items.at(-1)!,
    id: 20001 + index, entity_text: `User-${String(index + 1).padStart(2, '0')}`,
  })),
];
const sidebarDemoChanges = {
  href: '/app/report/security.events.chains?domain=7', total: 4,
  items: [
    { at: stamp('13.12, 08:45'), name: 'Password Policy', kind: 'password', field: 'password_min_length', before: '7', after: '14' },
    { at: stamp('13.12, 07:31'), name: 'Helpdesk', event_id: 4728, initiator: 'demo-admin', value: 'demo-user' },
    { at: stamp('13.12, 06:45'), name: 'Password Policy', kind: 'password', field: 'lockout_threshold', before: '0', after: '5' },
    { at: stamp('13.12, 05:32'), name: 'Workstation Baseline', kind: 'gpo', operation: 'change', label: 'Версия', before: '13', after: '14' },
  ],
};

export const longHomeObjects = [
  String.raw`C:\ProgramData\Synthetic fixtures\Workstation maintenance\Inventory migration\Refresh client caches.exe`,
  String.raw`\\example.test\SYSVOL\example.test\Policies\Machine\Scripts\Startup\Install engineering workstation profiles.ps1`,
  'контроллер-северного-офиса-03.subdivision.example.test',
  'Операторы резервного копирования рабочих станций региона',
  'svc-scheduled-inventory-export.north.example.test',
];

export async function setupHome(page: Page, changes: typeof context.changes | { total: 0; href: string; items: [] } = context.changes,
  confirmedSidebar = false, longContent = false, locale: 'ru' | 'en' = 'ru', kindLabels: string[] = [], failures = 6) {
  // The current queue in this fixture contains only new and active group representatives.
  // Deferred and resolved groups contribute to All, never to the open severity buckets.
  const current = confirmedSidebar ? sidebarDemoRows : items;
  const open = current.filter(row => row.status === 'new');
  const active = current.filter(row => row.status === 'active');
  const openBySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const row of open) openBySeverity[row.severity] += 1;
  const deferred = 1, resolved = 4;
  const counts = { current: current.length, open: open.length, active: active.length, deferred, resolved,
    all: current.length + deferred + resolved };
  const read = (path: string) => JSON.parse(readFileSync(new URL('../../../' + path, import.meta.url), 'utf8'));
  const definition = read('server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json')
    .find((item: { key: string }) => item.key === 'security.problems');
  const navigation = read('config/navigation_v3.json');
  const capabilities = ['operations.view', 'problem.view', 'investigations.manage'];
  await page.addInitScript(value => {
    localStorage.setItem('sli.locale', value);
    localStorage.setItem('sli.theme', 'dark');
    localStorage.setItem('sli.timeZone', 'Asia/Bangkok');
  }, locale);
  await page.route('/api/**', async route => {
    const { pathname, searchParams } = new URL(route.request().url());
    let json: unknown = {};
    if (pathname === '/api/v1/ui/bootstrap') json = { api_version: 'v1', effective_role: 'admin',
      principal: { username: 'admin', role: 'admin' }, capabilities, navigation: [] };
    if (pathname === '/api/v1/access/effective') json = { subject: { type: 'user', id: 1, username: 'admin' },
      capabilities, reports: ['security.problems', ...(confirmedSidebar ? ['security.events.chains', 'ad.state'] : [])]
        .map(report_key => ({ report_key, allowed: true })) };
    if (pathname === '/api/v2/reports') json = { contract_id: 'sli.report-catalog.v2', navigation, items: [] };
    if (pathname === '/api/v1/home/summary') json = searchParams.get('section') === 'trend'
      ? { ...trend, ...(kindLabels.length ? {
        kinds: kindLabels.map((label, index) => ({ key: 'kind' + index, label })),
        items: trend.items.map((item, index) => ({ ...item, kinds: { ['kind' + index % kindLabels.length]: item.high },
          new_by_kind: { ['kind' + index % kindLabels.length]: item.new_by_severity.high } })),
      } : {}), open_by_severity: openBySeverity,
        ...(longContent ? { top_objects: longHomeObjects.map((name, i) => ({ ...trend.top_objects[i % trend.top_objects.length], name })) } : {}) } : {
      ...context, changes, ...(confirmedSidebar ? {
        domain_id: 7, weak_spots: { ...context.weak_spots, total: 17 }, changes: sidebarDemoChanges,
        sidebar_counts: { domain_changes: 1, ad_failures: failures, ad_total: 24 },
      } : {}),
    };
    if (pathname === '/api/v2/reports/ad.infrastructure') json = {
      ...read('server-dotnet/src/Sli.Server/Ad/report-definitions.json')['ad.infrastructure'].declaration,
      default_domain_id: 7, filter_options: { domain: [{ value: '7', label: 'example.test' }] },
    };
    if (pathname.endsWith('/ad.infrastructure/data')) json = {
      contract_id: 'sli.report-result.v2', report_key: 'ad.infrastructure', state: 'ok',
      items: Array.from({ length: 24 }, (_, i) => ({
        row_id: String(i + 1), control_id: 'dc.dns', label: 'DNS', entity_type: 'domain_controller',
        entity_name: 'dc' + (i + 1) + '.example.test', domain_name: 'example.test',
        qualification: i < failures ? 'failed' : i === 6 ? 'not_evaluated' : i === 7 ? 'policy_not_defined' : 'passed',
        actual_value: i < failures ? 'failed' : i === 6 ? 'not_collected' : 'passed',
        expected_condition: locale === 'en' ? 'Controller registered in DNS' : 'Контроллер зарегистрирован в DNS',
      })),
      has_more: false, next_cursor: null, filtered_count: 24, metrics: [], series: {}, coverage: {},
      filter_options: {}, limitations: [], window: {},
    } satisfies ReportResultDto;
    if (pathname === '/api/v2/reports/security.problems') json = { ...definition, default_domain_id: 7,
      filter_options: { domain: [{ value: '7', label: 'example.test' }] } };
    if (pathname.endsWith('/security.problems/data')) {
      const cohort = searchParams.get('cohort');
      const group = cohort ? items.find(item => JSON.stringify(item.problem_cohort) === cohort) : undefined;
      const selected = group ? [{ ...group, problem_cohort: null, occurrence_count: 1 },
        { ...group, problem_cohort: null, occurrence_count: 1, id: group.id - 100, queue_participant: 'it.support' }] : cohort ? [] : current;
      const display = longContent ? selected.map(row => row.id === 10477 ? {
        ...row, entity_text: longHomeObjects[2], actor_text: longHomeObjects[4],
        queue_fact: `Создана задача планировщика. Путь: ${longHomeObjects[0]}`,
      } : row) : selected;
      const limit = Number(searchParams.get('limit')) || 50;
      const hasMore = selected.length > limit;
      json = { contract_id: 'sli.report-result.v2', report_key: 'security.problems',
        metrics: [], limitations: [],
        items: display.slice(0, limit).map(row => locale === 'en' && englishHeadlines[row.id] ? {
          ...row, title_text: englishHeadlines[row.id],
          queue_fact: row.id === 10479 ? 'Member: i.petrova · Added by: adm.sidorov' : row.queue_fact,
        } : row), state: 'ok', filtered_count: selected.length, has_more: hasMore, next_cursor: hasMore ? 'fixture-page-2' : null, filter_options: {},
        series: { queue_counts: counts } };
    }
    await route.fulfill({ json });
  });
}
