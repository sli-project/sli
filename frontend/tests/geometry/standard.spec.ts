import { expect, test, type Page } from '@playwright/test';
import { createTableViewFixture } from '../table-view-fixture';
import { observedEventAge } from './event-age-fixture';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { ReportColumnDto, ReportDefinitionDto, ReportResultDto } from '../../src/api/report-v2-types';

// Promote a screen only after all checks pass. Keep failures visible in the
// report while the corresponding screen is being brought up to the standard.
const screens = [
  { key: 'security.problems', enforced: false, nocStrip: true },
  { key: 'ad.users.v2', enforced: true, nocStrip: true },
  { key: 'ad.computers.v6', enforced: true, nocStrip: false },
  { key: 'ad.gpo.v2', enforced: true, nocStrip: true },
  { key: 'ad.infrastructure', enforced: true, nocStrip: true },
  { key: 'events.journal', enforced: false, nocStrip: true },
  { key: 'security.events.chains', enforced: true, nocStrip: true },
] as const;

test.use({
  viewport: { width: 1440, height: 900 },
  // Optional offline local browser; CI uses Playwright's installed Chromium.
  launchOptions: { executablePath: process.env.SLI_TEST_CHROMIUM_EXECUTABLE_PATH },
});

const readJson = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'));
const catalog: ReportDefinitionDto[] = readJson('../../../server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json');
const ad: Record<string, { declaration: ReportDefinitionDto }> = readJson('../../../server-dotnet/src/Sli.Server/Ad/report-definitions.json');
const gpo: { declaration: ReportDefinitionDto } = readJson('../../../server-dotnet/src/Sli.Server/Gpo/declaration.json');
const navigation = readJson('../../../config/navigation_v3.json');
const adSettings = readJson('../../../config/plugin_settings_schema/sli.ad.settings.json');
const observed = '2026-11-10T12:00:00Z';
const statusAgentId = '00000000-0000-4000-8000-000000000001';
const problemBuckets = Array.from({ length: 7 }, (_, index) => ({
  at: `2026-11-${String(4 + index).padStart(2, '0')}T00:00:00Z`,
  critical: index === 0 ? 1 : 0, high: index === 0 ? 38 : 3 + index, medium: 2, low: 1,
  kinds: { kind1: index === 0 ? 1 : 0, kind2: index === 0 ? 37 : 3 + index, kind3: 1, kind4: 1, kind5: 1, other: 1 },
  new_by_severity: { critical: index === 0 ? 1 : 0, high: 1, medium: 0, low: 0 },
  new_by_kind: index === 0 ? { kind1: 1, kind2: 1 } : { kind2: 1 },
}));
const userReviewReason = { key: 'locked_out', label: 'Учётная запись заблокирована', severity: 'high' };
const userDeviationLabel = 'Заблокирована';
const definitions = new Map(screens.map(({ key }) => {
  // Literal AD endpoints take precedence over the generic report route.
  const raw = key === 'ad.gpo.v2' ? gpo.declaration : ad[key]?.declaration ?? catalog.find(item => item.key === key);
  if (!raw) throw new Error(`Missing .NET declaration: ${key}`);
  const definition = structuredClone(raw);
  definition.default_domain_id = 1;
  definition.default_domain_state = 'available';
  definition.filter_options = Object.fromEntries(definition.params.filter(param => param.options_from || param.kind === 'domain')
    .map(param => [param.options_from ?? param.key, [{ value: '1', label: 'example.test' }]]));
  return [key, definition] as const;
}));

function rowFor(columns: ReportColumnDto[], index: number): Record<string, unknown> {
  const name = `Объект ${index + 1}`;
  const row: Record<string, unknown> = {};
  for (const column of columns) {
    const value = column.kind === 'date' || column.kind === 'datetime' ? observed
      : column.kind === 'number' ? index + 1 : column.kind === 'boolean' ? true
      : column.kind === 'list' ? [name] : column.kind === 'state' ? Object.keys(column.labels ?? {})[0] ?? 'active' : name;
    const parts = (column.path ?? column.key).split('.');
    let target = row;
    for (const part of parts.slice(0, -1)) target = (target[part] ??= {}) as Record<string, unknown>;
    target[parts.at(-1)!] = value;
  }
  // Realistic fields used by custom cells and the default AD check lists.
  return { ...row, id: index + 1, entity_id: `object-${index + 1}`, row_id: `row-${index + 1}`, event_db_id: index + 1,
    key: `check-${index + 1}`, title: 'Проверьте настройки учётной записи', title_text: 'Изменены настройки учётной записи',
    display_name: name, sam: name, domain_id: 1, domain_name: 'example.test',
    sid: `S-1-5-21-100000001-200000002-300000003-${1000 + index}`, ip: '192.0.2.10',
    status: 'new', severity: 'high', severity_text: 'Высокая', status_text: 'Требует решения',
    total: 1, new_count: 1, remaining_objects: 0, last_seen_utc: observed,
    objects: [{ name, domain_name: 'example.test', entity_id: `object-${index + 1}`, computer_type: 'domain_controller' }],
    evidence: [], status_history: [], occurrence_count: 1, repeat_count: 1,
  };
}

function resultFor(definition: ReportDefinitionDto, count = 60): ReportResultDto {
  const items = Array.from({ length: count }, (_, index) => ({ ...rowFor(definition.columns, index),
    ...(definition.key === 'ad.gpo.v2' ? {
      id: `gpo-00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`,
      guid: `00000000-0000-4000-8000-${String(index + 1).padStart(12, '0')}`,
      link_count: index === 0 ? 0 : 1, unlinked: index === 0,
      computer_directory_version: 12, computer_sysvol_version: 12,
      user_directory_version: 11, user_sysvol_version: 11,
    } : {}),
    ...(definition.key === 'security.problems' ? { allowed_statuses: ['new', 'active', 'false_positive', 'closed'] } : {}),
    ...(definition.key === 'ad.computers.v6' && index % 2 === 0
      ? { status: 'checked', status_text: 'Проверено', total: 2, new_count: 0 } : {}),
    ...(definition.key === 'ad.infrastructure' ? { entity_type: 'domain_controller', entity_name: `dc-${index + 1}.example.test`,
      label: 'DNS', actual_value: index < 50 ? 'failed' : 'passed', expected_condition: 'Пройдено',
      qualification: index < 50 ? 'failed' : 'passed', observed_at_utc: observed } : {}),
  }));
  return {
    contract_id: 'sli.report-result.v2', report_key: definition.key, state: 'partial',
    state_details: { reason: 'freshness_exceeded', source: 'dc01.example.test', stale_since_utc: observed,
      source_issues: [{ source: 'dc01.example.test', reason: 'freshness_exceeded', since_utc: observed }] },
    items, has_more: false, next_cursor: null, filtered_count: count,
    domains: [{ id: 1, display_name: 'example.test', freshness: { observed_at_utc: observed } }],
    coverage: { state: 'partial', population: count, affected_objects: count, not_evaluated_count: 0,
      ...(definition.key === 'ad.gpo.v2' ? { observed_at_utc: observed, domain_id: 1 } : {}),
      domains: [{ domain_id: 1, domain_name: 'example.test', observed_at_utc: observed, state: 'partial' }] },
    metrics: definition.key === 'ad.gpo.v2' ? ['attention', 'unverified', 'assignment', 'all', 'linked', 'unlinked'].map(view => ({
      key: view, label: view, value: ['attention', 'unlinked'].includes(view) ? 0 : count, filter: { view },
    })) : [], series: {}, filter_options: definition.filter_options, limitations: [], window: {},
    collections: Object.fromEntries(definition.views.filter(view => view.source && view.source !== 'items')
      .map(view => [view.source!, Array.from({ length: count }, (_, index) => rowFor(view.columns ?? definition.columns, index))])),
  };
}

async function installStandardFixtures(page: Page, count = 60, firstProblemEvidence = 1, preferences: {
  locale: string; theme: string; computerObjects?: boolean; settings?: boolean; problemsStart?: boolean; systemStatus?: boolean;
} = { locale: 'ru', theme: 'light' }) {
  const unexpected: string[] = [];
  const tableView = createTableViewFixture();
  const servedData: string[] = [];
  const decisions: unknown[] = [];
  let firstProblemStatus = 'new';
  await page.addInitScript(({ locale, theme }) => {
    localStorage.setItem('sli.locale', locale);
    localStorage.setItem('sli.theme', theme);
  }, preferences);
  await page.route(url => url.pathname.startsWith('/api/'), async route => {
    const { pathname, searchParams } = new URL(route.request().url());
    const view = tableView(pathname, route.request().method(), () => route.request().postDataJSON());
    if (view) {
      await route.fulfill({ json: view });
      return;
    }
    const problemDetail = pathname.match(/^\/api\/v2\/reports\/security\.problems\/rows\/([12])\/detail$/);
    let body: unknown;
    let status = 200;
    const settingsCapabilities = preferences.settings ? ['access.manage'] : [];
    if (pathname === '/api/v1/ui/bootstrap') body = { api_version: 'v1', effective_role: 'admin',
      principal: { username: 'synthetic.operator', role: 'admin' }, server_time_zone: 'Asia/Novosibirsk',
      capabilities: ['operations.view', 'investigations.manage', ...settingsCapabilities], navigation: [] };
    else if (pathname === '/api/v1/access/effective') body = { subject: { type: 'user', id: 1, username: 'synthetic.operator', coarse_role: 'admin' },
      platform_owner: preferences.settings === true, capabilities: ['operations.view', 'problem.view', 'investigations.manage', ...settingsCapabilities,
        ...(preferences.computerObjects ? ['objects.computers'] : [])],
      reports: [...screens.map(({ key }) => ({ report_key: key, allowed: true })), { report_key: 'ad.computer-logons', allowed: true }] };
    else if (pathname === '/api/v2/reports') body = { contract_id: 'sli.report-catalog.v2', navigation, items: [] };
    else if (pathname === '/api/diagnostics/overview') body = {
      status: 'ok', release_metadata: { release_tag: '26.0.385-0123456789ab', installed_at_utc: observed },
    };
    else if (pathname === '/api/v1/operations/overview') body = searchParams.get('view') === 'storage'
      ? { storage: { places: [
        { place: 'database', path: '/fixture/pgdata', free_bytes: 3 * 1024 ** 3, total_bytes: 5 * 1024 ** 3, forecast_days: 12 },
        { place: 'inbox', path: '/fixture/inbox', free_bytes: 12 * 1024 ** 3, total_bytes: 20 * 1024 ** 3, forecast_days: null },
      ] } } : { generated_at_utc: observed, workers: { status: 'ok', items: [
        { worker_name: 'semantic', state: 'active', status: 'running', started_at: observed },
        { worker_name: 'notification_delivery', state: 'active', status: 'running', started_at: observed },
      ] } };
    else if (pathname === '/api/v1/operations/security-log-full') body = { items: [] };
    else if (preferences.systemStatus && pathname === '/api/v1/operations/system-update'
      && route.request().method() === 'GET' && searchParams.size === 0) body = {
      installed: '26.0.385', available: null, candidate: null, checked: observed,
      checking: false, checkError: null, pending: false, running: false,
      notes: null, requested: null, steps: null, step: null, result: null, duration: null, reason: null, log: null, history: null,
    };
    else if (pathname === '/api/v1/notification-channels/workspace') body = {
      can_configure: false, channels: [{ kind: 'telegram', enabled: true, last_accepted_at: observed }],
    };
    else if (pathname === '/api/v1/overview') body = { collection_freshness: { state: 'partial' } };
    else if (pathname === '/api/v1/home/summary' && searchParams.get('section') === 'trend') {
      const from = '2026-11-04T00:00:00Z', to = '2026-11-11T00:00:00Z';
      const kinds = ['Sign-in after repeated password attempts', 'Password spray', 'Security log cleared', 'Account decoy used', 'Scheduled task created', 'Other'];
      body = { bucket: 'day', from, to,
        kinds: kinds.map((label, index) => ({ key: index === 5 ? 'other' : `kind${index + 1}`, label })),
        items: problemBuckets,
        open_by_severity: { critical: 1, high: 5, medium: 1, low: 1 },
      };
    }
    else if (pathname === '/api/v1/home/summary') body = {
      from: searchParams.get('from'), to: searchParams.get('to'), updated_at: observed,
      since_previous_login: { new_count: 14, closed_count: 6,
        new_href: '/app/report/security.problems?queue_view=all&created_from=2026-11-04T00:00:00Z&created_to=2026-11-11T00:00:00Z',
        closed_href: '/app/report/security.problems?queue_view=resolved&closed_from=2026-11-04T00:00:00Z&closed_to=2026-11-11T00:00:00Z' },
      weak_spots: { items: [{ id: 'dns-1', name: 'dc01.example.test', label: 'DNS', expected: 'Работает', actual: 'Ошибка', at: observed }],
        failed: [], href: '/app/report/ad.infrastructure', total: 1 },
      changes: { items: [{ at: observed, name: 'test.operator', event_id: 4720, initiator: 'test.admin' }], href: '/app/report/security.events.chains' },
    };
    else if (pathname === '/api/v1/domains') body = { items: [{ id: 1, display_name: 'example.test',
      freshness: { snapshot_state: 'partial', observed_at_utc: observed } }] };
    else if (preferences.settings && pathname === '/api/v1/plugins') body = { items: ['sli.ad', 'sli.file-audit', 'sli.workstations']
      .map(plugin_id => ({ plugin_id, installed: true, configured: true, enabled: true })) };
    else if (preferences.settings && pathname === '/api/plugins/sli.ad/settings') body = {
      plugin_id: 'sli.ad', schema: adSettings.settings, rules: adSettings.rules, sources: {},
      values: Object.fromEntries(Object.entries(adSettings.settings.properties).map(([key, node]) => [key, (node as { default: unknown }).default])),
    };
    else if (preferences.systemStatus && pathname === '/api/v1/setup/event-age'
      && route.request().method() === 'GET' && searchParams.size === 0) body = observedEventAge(statusAgentId, 1, observed);
    else if (preferences.systemStatus && pathname === '/api/v1/setup/status') body = {
      sources: [], domains: [], domain_controllers: [],
      agent_collection: { state: 'current', checked_at_utc: observed, active_agents: 1, current_agents: 1, connected_domain_controllers: 1,
        items: [{ id: statusAgentId, host_id: '00000000-0000-4000-8000-000000000002',
          name: 'dc01.example.test', domains: ['example.test'], state: 'current', connection: 'online',
          last_seen: observed, last_packet_at: observed, href: '/app/agents', policy_revision: 1, applied_policy_revision: 1,
          modules: [{ module_id: 'sli.windows.ad-dc', channels: [
            { channel: 'Security', state: 'current', last_packet_at: observed, last_import_at: observed },
          ] }],
        }],
      },
    };
    else if (preferences.settings && pathname === '/api/v1/setup/status') body = { sources: [], domains: [], domain_controllers: [] };
    else if (preferences.settings && pathname === '/api/v1/setup/domains') body = { items: [{ fqdn: 'example.test' }] };
    else if (preferences.settings && pathname === '/api/v1/platform-settings') body = { items: [
      { key: 'server.timezone', value: 'UTC' },
      { key: 'security.working_time', value: JSON.stringify({ timezone: 'Asia/Novosibirsk', weekdays: [0, 1, 2, 3, 4], start: '09:00', end: '18:00', excluded_dates: [], exceptions: [] }) },
    ] };
    else if (pathname === '/api/findings/risk-responsibles' && route.request().method() === 'GET') {
      body = { items: [] };
    }
    else if (pathname === '/api/findings/queue-decisions' && route.request().method() === 'POST') {
      const decision = route.request().postDataJSON();
      decisions.push(decision);
      firstProblemStatus = decision.state;
      body = { status: 'ok', changed: 1 };
    }
    else if (problemDetail && route.request().method() === 'GET') {
      const evidenceCount = problemDetail[1] === '1' ? firstProblemEvidence : 1;
      body = {
        ...resultFor(definitions.get('security.problems')!, 0),
        items: Array.from({ length: evidenceCount }, (_, index) => ({
          event_id: 4625, event_db_id: index + 1, evidence_id: index + 1,
          time_created_utc: observed, hostname: 'dc.example.test',
        })),
      };
    }
    else if (pathname === '/api/v1/events/1' && firstProblemEvidence > 1 && route.request().method() === 'GET') {
      body = { item: { event_db_id: 1, event_id: 4625, time_created_utc: observed } };
    }
    else if (pathname === '/api/v2/reports/security.problems/password-coverage' && route.request().method() === 'GET') {
      body = {
        contract_id: 'sli.report-result.v2', report_key: 'security.problems', state: 'partial',
        items: [], has_more: false, next_cursor: null, filtered_count: null,
        coverage: { password_detection: { availability: 'unavailable', as_of: null, rows: [], has_more: false } },
        limitations: [{ code: 'password_coverage_incomplete', text: 'Password detection coverage is incomplete.' }],
        metrics: [], series: {}, filter_options: {}, window: {},
      } satisfies ReportResultDto;
    }
    else {
      const match = pathname.match(/^\/api\/v2\/reports\/([^/]+)(\/data)?$/);
      const definition = match && definitions.get(decodeURIComponent(match[1]) as typeof screens[number]['key']);
      if (definition) {
        if (match![2]) {
          const result = resultFor(definition, count);
          if (definition.key === 'events.journal' && searchParams.get('finding') === '1' && searchParams.get('domain') === '1') {
            result.items = Array.from({ length: firstProblemEvidence }, (_, index) => ({
              id: index + 1, event_id: 4625, time_created_utc: observed,
              journal_action: 'failed_logon', journal_result: 'failure', journal_finding_id: 1,
            }));
            result.filtered_count = result.items.length;
          }
          if (definition.key === 'ad.users.v2' && searchParams.get('tab') === 'checks' && searchParams.get('account_rows') === 'yes') {
            const start = Number(searchParams.get('cursor') ?? '0');
            const end = start + Number(searchParams.get('limit') ?? '50');
            result.items = result.items.slice(start, end).map((row, index) => ({
              ...row, entity_id: start + index + 1, enabled: true, review_reasons: [userReviewReason],
            }));
            result.has_more = end < count;
            result.next_cursor = result.has_more ? String(end) : null;
            result.filter_options = { ...result.filter_options, check: [
              { value: userReviewReason.key, label: userReviewReason.label, count },
            ] };
          }
          if (definition.key === 'ad.computers.v6' && searchParams.get('tab') === 'computers') {
            result.items.forEach((row, index) => {
              row.entity_id = index + 1;
              row.computer_type = 'domain_controller';
            });
          }
          if (definition.key === 'security.problems') {
            if (result.items[0]) result.items[0].status = firstProblemStatus;
            if (preferences.problemsStart) {
              result.items.forEach((item, index) => {
                item.severity = index === 0 ? 'critical' : index === 6 ? 'medium' : index === 7 ? 'low' : 'high';
                item.last_seen_utc = `2026-11-${String(4 + Math.max(0, index - 1)).padStart(2, '0')}T02:00:00Z`;
                item.created_at = index === 1 ? '2026-11-03T02:00:00Z' : item.last_seen_utc;
              });
              const from = searchParams.get('activity_from');
              const to = searchParams.get('activity_to');
              if (from && to) result.items = result.items.filter(item => Date.parse(String(item.last_seen_utc)) >= Date.parse(from)
                && Date.parse(String(item.last_seen_utc)) < Date.parse(to));
              result.filtered_count = result.items.length;
              const total = problemBuckets.filter(item => !from || !to ||
                (Date.parse(item.at) >= Date.parse(from) && Date.parse(item.at) < Date.parse(to)))
                .reduce((sum, item) => sum + item.critical + item.high + item.medium + item.low, 0);
              result.series = { queue_counts: { all: total, open: result.items.length, active: 0, deferred: 0,
                resolved: total - result.items.length } };
            }
            if (firstProblemEvidence > 1) {
              result.items.forEach((item, index) => {
                if (index % 3 !== 1) return;
                item.entity_text = 'Служебная учётная запись подразделения внутренних операций';
                item.queue_attack = {
                  accounts: ['operator.one', 'operator.two', 'operator.three', 'operator.four'],
                  addresses: ['192.0.2.10'], account_count: 12, event_count: 64,
                };
              });
            }
            if (searchParams.has('id')) {
              result.items = result.items.filter(item => String(item.id) === searchParams.get('id'));
              result.filtered_count = result.items.length;
            }
          }
          body = result;
          servedData.push(definition.key);
        } else body = definition;
      } else {
        unexpected.push(`${route.request().method()} ${pathname}`);
        status = 501; body = { error: 'standard_unmocked_request' };
      }
    }
    await route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
  });
  return { unexpected, servedData, decisions };
}

test.describe('author footer at 1456px', () => {
  test.use({ viewport: { width: 1456, height: 900 } });

  for (const [path, screenshot] of [
    ['/app/report/security.problems', 'problems-footer.png'],
    ['/app/admin/status', 'system-status-footer.png'],
    ['/login', 'sign-in-footer.png'],
  ] as const) {
    test(`fits at the end of ${path}`, async ({ page }, info) => {
      const signIn = path === '/login';
      const systemStatus = path === '/app/admin/status';
      const { unexpected } = await installStandardFixtures(page, 25, 1, {
        locale: 'ru', theme: 'light', settings: systemStatus, systemStatus,
      });
      if (signIn) {
        const files = new Map([
          ['/login', 'login.html'],
          ['/sli-login.js', 'sli-login.js'],
          ['/sli-login.css', 'sli-login.css'],
          ...['sli-logo', 'feature-eye', 'feature-brain', 'feature-shield', 'collector-server']
            .map(name => [`/assets/sli-login/${name}.svg`, `assets/sli-login/${name}.svg`] as const),
        ]);
        await page.route(url => files.has(url.pathname), route => route.fulfill({
          path: fileURLToPath(new URL(`../../../web/app/${files.get(new URL(route.request().url()).pathname)}`, import.meta.url)),
        }));
        await page.route(url => url.pathname.startsWith('/api/'), route => {
          unexpected.push(route.request().url());
          return route.abort();
        });
      }
      await page.goto(path);
      const column = page.locator(signIn ? 'main' : 'main .sli-ds-shell__content');
      const footer = column.locator(':scope > footer');
      await expect(footer).toHaveText(signIn ? '© 2026 SoftAIengineering' : 'SLI 26.0.385 · © 2026 SoftAIengineering', { timeout: 30_000 });
      await expect(footer.getByRole('link', { name: 'SoftAIengineering' })).toHaveAttribute('href', 'mailto:softaiengineering@gmail.com');
      const rows = column.locator('table tbody tr');
      if (systemStatus) await expect(column.getByRole('button', { name: 'Проверить', exact: true })).toBeEnabled();
      if (!signIn) {
        await expect(rows.first()).toBeVisible();
        if (!systemStatus) await column.locator('table').first().locator('tbody tr').last().scrollIntoViewIfNeeded();
        await rows.last().scrollIntoViewIfNeeded();
      }
      const geometry = await footer.evaluate(element => {
        const bounds = element.getBoundingClientRect();
        const columnBounds = element.parentElement!.getBoundingClientRect();
        const rowBottom = Math.max(0, ...Array.from(element.parentElement!.querySelectorAll('table tbody tr'), row =>
          Math.min(row.getBoundingClientRect().bottom, row.closest('.sli-ds-table__scroll')?.getBoundingClientRect().bottom ?? Infinity)));
        return {
          height: bounds.height,
          insideColumn: bounds.left >= columnBounds.left && bounds.right <= columnBounds.right,
          gapAfterTableRows: bounds.top - rowBottom,
          viewport: innerWidth,
          document: document.documentElement.scrollWidth,
        };
      });
      expect(geometry.height).toBeGreaterThan(0);
      expect(geometry.height).toBeLessThanOrEqual(24);
      expect(geometry.insideColumn).toBe(true);
      expect(geometry.gapAfterTableRows).toBeGreaterThanOrEqual(0);
      expect(geometry.document).toBe(geometry.viewport);
      expect(unexpected).toEqual([]);
      const screenshotPath = info.outputPath(screenshot);
      await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
      await expect(footer).toBeInViewport();
      await page.screenshot({ path: screenshotPath, fullPage: signIn, animations: 'disabled' });
      await info.attach(screenshot, { path: screenshotPath, contentType: 'image/png' });
      await info.attach('footer-geometry', { body: JSON.stringify(geometry), contentType: 'application/json' });
    });
  }
});

async function measureStandard(page: Page) {
  return page.locator('main').evaluate(main => {
    const visible = (element: Element) => {
      if (!element.checkVisibility({ checkVisibilityCSS: true, checkOpacity: true })) return false;
      // Screen-reader-only text uses a clipped one-pixel box and is not painted.
      if (element.closest('.sli-ds-sr-only')) return false;
      // Closed details may retain layout boxes for their unpainted children.
      for (let parent = element.parentElement; parent; parent = parent.parentElement) {
        if (parent.matches('details:not([open])') && !parent.querySelector(':scope > summary')?.contains(element)) return false;
      }
      return element.getBoundingClientRect().height > 0;
    };
    const table = [...main.querySelectorAll('table, .sli-ds-review-list[data-compact]')].find(visible);
    const top = table?.getBoundingClientRect().top ?? null;
    let words = 0;
    const text: string[] = [];
    const walker = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const parent = walker.currentNode.parentElement;
      if (!parent || !visible(parent)) continue;
      const value = walker.currentNode.textContent?.trim() ?? '';
      text.push(value);
      if (top !== null && parent.getBoundingClientRect().bottom <= top) words += value.split(/\s+/).filter(Boolean).length;
    }
    const rows = table ? [...table.querySelectorAll('tbody tr, .sli-ds-review-list__item')].filter(visible) : [];
    const above = (selector: string) => [...main.querySelectorAll(selector)].filter(element =>
      visible(element) && (top === null || element.getBoundingClientRect().top < top)).length;
    const visibleText = text.join(' ').replace(/\s+/g, ' ').toLowerCase();
    const forbidden = ['не подтвержд', 'не доказ', 'полнот', 'не означает', 'evidence', 'когорт', 'нет данных', 'не оценено',
      'not confirmed', 'not proven', 'completeness', 'does not mean', 'cohort', 'no data', 'not evaluated'];
    return {
      rowHeight: rows[0] ? Math.round(rows[0].getBoundingClientRect().height) : null,
      rowsVisible: rows.filter(row => { const rect = row.getBoundingClientRect(); return rect.bottom <= innerHeight && rect.top >= 0; }).length,
      tableTop: top === null ? null : Math.round(top), wordsAboveTable: top === null ? null : words,
      columns: table ? [...table.querySelectorAll('thead th, .sli-ds-review-list__heading > span')].filter(visible).length : 0,
      bannersAboveTable: above('.sli-ds-state--banner'), calloutsAboveTable: above('.sli-ds-callout'), paragraphsAboveTable: above('p'),
      forbiddenText: forbidden.filter(word => visibleText.includes(word)),
      horizontalOverflow: [document.documentElement, document.body, document.getElementById('root')].some(element =>
        element && element.scrollWidth > element.clientWidth),
    };
  });
}

type StandardBudget = {
  minimumRows?: number;
  maxTableTop?: number;
  maxWordsAboveTable?: number;
};

const NOC_STRIP_BUDGET: StandardBudget = {
  minimumRows: 10,
  maxTableTop: 540,
  maxWordsAboveTable: 120,
};

function standardViolations(m: Awaited<ReturnType<typeof measureStandard>>, budget: number | StandardBudget = 14) {
  const {
    minimumRows = 14,
    maxTableTop = 300,
    maxWordsAboveTable = 30,
  } = typeof budget === 'number' ? { minimumRows: budget } : budget;
  const failures: string[] = [];
  if (m.rowsVisible < minimumRows) failures.push(`rowsVisible: ${m.rowsVisible} < ${minimumRows}`);
  if (m.rowHeight === null || m.rowHeight > 30) failures.push(`rowHeight: ${m.rowHeight} (max 30)`);
  if (m.wordsAboveTable === null || m.wordsAboveTable > maxWordsAboveTable) failures.push(`wordsAboveTable: ${m.wordsAboveTable} (max ${maxWordsAboveTable})`);
  if (m.tableTop === null || m.tableTop > maxTableTop) failures.push(`tableTop: ${m.tableTop} (max ${maxTableTop})`);
  if (m.columns === 0 || m.columns > 7) failures.push(`columns: ${m.columns} (1–7)`);
  for (const key of ['bannersAboveTable', 'calloutsAboveTable', 'paragraphsAboveTable'] as const) {
    if (m[key]) failures.push(`${key}: ${m[key]}`);
  }
  if (m.forbiddenText.length) failures.push(`forbiddenText: ${m.forbiddenText.join(', ')}`);
  if (m.horizontalOverflow) failures.push('horizontalOverflow');
  return failures;
}

for (const screen of screens) {
  test(`UI standard: ${screen.key}`, async ({ page }, testInfo) => {
    const { unexpected, servedData, decisions } = await installStandardFixtures(page);
    const errors: string[] = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(`/app/report/${screen.key}${screen.key === 'ad.computers.v6' ? '?tab=checks' : ''}`);
    const definition = definitions.get(screen.key)!;
    const isProblems = screen.key === 'security.problems';
    const title = isProblems ? 'Проблемы' : screen.key === 'ad.infrastructure' ? 'Состояние AD' : definition.title;
    await expect(page.locator('main').getByRole('heading', { level: 1 })).toHaveText(title, { timeout: 30_000 });
    if (isProblems) await expect(page).toHaveURL(/\/app\/(?:\?|$)/);
    // Computer checks have hidden object-preview tables inside each closed row.
    const rows = screen.key === 'ad.computers.v6' ? '.sli-ds-review-list__item' : 'tbody tr:not([data-group])';
    const isGpo = screen.key === 'ad.gpo.v2';
    const isUsers = screen.key === 'ad.users.v2';
    const isAdState = screen.key === 'ad.infrastructure';
    const policiesPanel = page.getByRole('tabpanel', { name: 'Политики', exact: true });
    const list = isUsers ? page.getByRole('table', { name: 'Требуют проверки', exact: true })
      : isGpo ? policiesPanel.getByRole('table', { name: definition.title, exact: true })
      : isAdState ? page.getByRole('table', { name: 'Параметры', exact: true })
      : isProblems ? page.getByRole('table', { name: title, exact: true }) : page.locator('main');
    await expect(list.locator(rows)).toHaveCount(isGpo || isUsers || isAdState ? 50 : 60);
    await page.evaluate(async () => {
      await document.fonts.ready;
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    });
    const measurements = await measureStandard(page);
    const violations = standardViolations(measurements, screen.nocStrip ? NOC_STRIP_BUDGET : 14);
    const report = { screen: screen.key, enforced: screen.enforced, ...measurements, violations };
    console.log(JSON.stringify(report));
    await testInfo.attach('standard.json', { body: Buffer.from(JSON.stringify(report, null, 2)), contentType: 'application/json' });
    const screenshot = testInfo.outputPath('screen.png');
    await page.screenshot({ path: screenshot });
    await testInfo.attach('screen.png', { path: screenshot, contentType: 'image/png' });
    if (isGpo) {
      const footer = policiesPanel.locator('.sli-ds-table__footer');
      const next = footer.getByRole('button', { name: 'Вперёд', exact: true });
      const previous = footer.getByRole('button', { name: 'Назад', exact: true });
      const policyNames = list.locator('tbody tr > td:first-child');
      const finalOnFirst = policyNames.filter({ hasText: /^Объект 50$/ });
      const firstOnNext = policyNames.filter({ hasText: /^Объект 51$/ });
      await expect(footer.getByRole('radiogroup', { name: 'Строк на странице' }).getByRole('radio', { name: '50', exact: true })).toBeChecked();
      await expect(footer.getByText('1–50 из 60', { exact: true })).toBeVisible();
      await expect(finalOnFirst).toHaveCount(1);
      await expect(firstOnNext).toHaveCount(0);
      await expect(previous).toBeDisabled();
      await next.click();
      await expect(list.locator(rows)).toHaveCount(10);
      await expect(footer.getByText('51–60 из 60', { exact: true })).toBeVisible();
      await expect(finalOnFirst).toHaveCount(0);
      await expect(firstOnNext).toHaveCount(1);
      await expect(policyNames.filter({ hasText: /^Объект 60$/ })).toHaveCount(1);
      await expect(next).toBeDisabled();
      await previous.click();
      await expect(list.locator(rows)).toHaveCount(50);
      await expect(footer.getByText('1–50 из 60', { exact: true })).toBeVisible();
      await expect(finalOnFirst).toHaveCount(1);
      await expect(firstOnNext).toHaveCount(0);
    }
    if (isProblems) {
      expect(measurements.horizontalOverflow).toBe(false);
      const scroll = page.locator('.sli-ds-table__scroll').filter({ has: list });
      // The 1440px start screen fits all columns and gives spare width to the primary fact.
      const headers = list.getByRole('columnheader');
      expect(Math.round((await headers.nth(4).boundingBox())!.width)).toBe(374);
      expect(await list.evaluate(table => table.clientWidth)).toBe(1182);
      expect(await scroll.evaluate(box => box.scrollWidth - box.clientWidth)).toBeLessThanOrEqual(1);
      expect(await scroll.evaluate(box => box.scrollWidth - box.querySelector('table')!.clientWidth)).toBeLessThanOrEqual(1);
      await headers.last().scrollIntoViewIfNeeded();
      await expect(headers.last()).toBeInViewport({ ratio: 1 });
      await headers.first().scrollIntoViewIfNeeded();
      await expect(headers.first()).toBeInViewport({ ratio: 1 });
      const first = list.locator(rows).first();
      const title = 'Изменены настройки учётной записи';
      await first.getByRole('link', { name: new RegExp(`^${title}`) }).first().click();
      const preview = page.getByRole('dialog', { name: title, exact: true });
      const fullPage = preview.getByRole('link', { name: 'Полная страница проблемы →' });
      await expect(fullPage).toBeInViewport({ ratio: 1 });
      await fullPage.click();
      const detail = page.locator('main');
      await expect(detail.getByRole('heading', { name: title, level: 1 })).toBeInViewport({ ratio: 1 });
      await expect(detail.getByRole('button', { name: 'Неудачный вход · 4625', exact: true })).toBeVisible();
      expect(await detail.evaluate(box => box.scrollWidth - box.clientWidth)).toBeLessThanOrEqual(1);
      const screenshot = testInfo.outputPath('problem-detail.png');
      await page.screenshot({ path: screenshot });
      await testInfo.attach('problem-detail.png', { path: screenshot, contentType: 'image/png' });
      const resolve = detail.getByRole('button', { name: 'Решить', exact: true });
      await resolve.click();
      const decision = page.getByRole('dialog', { name: 'Изменить состояние' });
      await decision.getByRole('button', { name: /Причина решения$/ }).click();
      await page.getByRole('option', { name: 'Реальная проблема (исправлено)', exact: true }).click();
      await decision.getByRole('button', { name: 'Сохранить решение' }).click();
      await expect(decision).toBeHidden();
      await expect(detail.locator('[data-state="closed"]')).toContainText('Решена');
      expect(decisions).toEqual([{ ids: [1], state: 'closed', classification: 'fixed' }]);
    }
    if (isUsers) {
      const first = list.locator(rows).first();
      await expect(first.getByText(userDeviationLabel, { exact: true })).toBeVisible();
      const account = first.getByRole('link', { name: 'Объект 1', exact: true });
      await expect(account).toHaveAttribute('href', /^\/app\/entities\/1\?return_to=/);
      await first.press('Enter');
      const panel = page.getByRole('dialog', { name: 'Объект 1' });
      await expect(panel.getByRole('tab', { name: 'Важное', exact: true, selected: true })).toBeVisible();
      await expect(panel.getByRole('listitem').filter({ hasText: userDeviationLabel })).toBeVisible();
      await expect(list).toBeVisible();
      await page.keyboard.press('Escape');
      await expect(panel).toHaveCount(0);
      await expect(first).toBeFocused();
      const search = page.getByRole('searchbox', { name: 'Поиск', exact: true });
      await search.fill('Объект');
      await Promise.all([
        page.waitForRequest(request => new URL(request.url()).searchParams.get('q') === 'Объект'),
        search.press('Enter'),
      ]);
      await expect(page).toHaveURL(/q=/);
    }
    if (isAdState) {
      await expect(page.locator('main').getByRole('tab')).toHaveCount(0);
      await expect(page.locator('main .sli-ds-table__toolbar input[type=search]')).toBeVisible();
      await expect(page.locator('main header').getByLabel(/^Период ·/)).toHaveCount(0);
      const passed = page.getByRole('button', { name: 'Пройдено 10', exact: true });
      await expect(passed).toHaveAttribute('aria-pressed', 'false');
      await passed.click();
      await expect(passed).toHaveAttribute('aria-pressed', 'true');
      await expect(list.locator(rows)).toHaveCount(10);
    }
    expect(unexpected, 'all API traffic must be synthetic and handled').toEqual([]);
    expect(errors, 'screen must render without errors even in monitoring mode').toEqual([]);
    expect(servedData).toContain(screen.key);
    if (screen.enforced) expect(violations, screen.key).toEqual([]);
    else testInfo.annotations.push({ type: 'ui-standard-monitor', description: violations.join('; ') || 'Ready to enforce' });
  });
}

for (const width of [1920, 2560]) {
  test(`Problems detail actions and keyboard access at ${width}`, async ({ page }, testInfo) => {
    await page.setViewportSize({ width, height: 1080 });
    const { unexpected } = await installStandardFixtures(page, 50, 25);
    await page.goto('/app/report/security.problems?domain=1');
    const main = page.locator('main');
    const queueRows = main.getByRole('table').first().locator('tbody > tr');
    const finding = (index: number) => queueRows.nth(index).getByRole('link', { name: /Изменены настройки учётной записи/ });
    const openProblem = async (index: number) => {
      await finding(index).press('Enter');
      const preview = page.getByRole('dialog', { name: 'Изменены настройки учётной записи', exact: true });
      const fullPage = preview.getByRole('link', { name: 'Полная страница проблемы →' });
      await expect(fullPage).toBeInViewport({ ratio: 1 });
      await fullPage.press('Enter');
      await expect(page).toHaveURL(url => url.searchParams.get('problem') === String(index + 1)
        && url.searchParams.get('domain') === '1');
    };
    await openProblem(0);

    await expect(main.getByRole('heading', { name: 'Изменены настройки учётной записи', level: 1 })).toBeInViewport({ ratio: 1 });
    const next = main.getByRole('button', { name: 'Следующая проблема' });
    const close = main.getByRole('button', { name: 'К списку' });
    const take = main.getByRole('button', { name: 'Взять в работу', exact: true });
    const defer = main.getByRole('button', { name: 'Отложить', exact: true });
    const resolve = main.getByRole('button', { name: 'Решить', exact: true });
    const eventButtons = main.getByRole('button', { name: 'Неудачный вход · 4625', exact: true });
    await expect(eventButtons).toHaveCount(25);
    const journal = main.getByRole('link', { name: 'Все в Журнале →' });
    // The first problem has no queue_attack. Its evidence happens to contain 4625s.
    await expect(journal).toHaveAttribute('href', '/app/report/events.journal?finding=1&domain=1&hide_open_problem_evidence=off&view=all');
    const actions = [next, close, take, defer, resolve, journal];
    for (const action of actions) await expect(action).toBeInViewport({ ratio: 1 });
    const measurements = {
      width, height: 1080,
      actions: await Promise.all(actions.map(action => action.boundingBox())),
      pageOverflow: await page.evaluate(() => document.documentElement.scrollWidth - innerWidth),
      evidenceOverflow: await main.locator('.sli-ds-table__scroll').evaluate(box => box.scrollWidth - box.clientWidth),
    };
    expect(measurements.pageOverflow).toBeLessThanOrEqual(1);
    expect(measurements.evidenceOverflow).toBeLessThanOrEqual(1);
    await testInfo.attach('detail-geometry.json', { body: JSON.stringify(measurements, null, 2), contentType: 'application/json' });
    await page.screenshot({ path: testInfo.outputPath('synthetic-detail.png') });
    await expect(close).toBeFocused();
    for (const action of [take, defer, resolve, journal]) {
      await page.keyboard.press('Tab');
      await expect(action).toBeFocused();
    }

    await eventButtons.first().focus();
    for (let i = 1; i < 25; i++) await page.keyboard.press('Tab');
    const lastEvent = eventButtons.last();
    await expect(lastEvent).toBeFocused();
    await expect(lastEvent).toBeInViewport({ ratio: 1 });
    await page.keyboard.press('Enter');
    await expect(lastEvent).toHaveAttribute('aria-expanded', 'true');
    await page.keyboard.press('Tab');
    const original = main.getByRole('link', { name: /Открыть исходное событие/ });
    await expect(original).toBeFocused();
    await expect(original).toHaveAttribute('href', '/app/events/25');
    await expect(original).toBeInViewport({ ratio: 1 });
    await journal.focus();
    await expect(journal).toBeInViewport({ ratio: 1 });
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(/\/app\/report\/events\.journal\?finding=1&domain=1&hide_open_problem_evidence=off&view=all$/);
    const eventLinks = page.getByRole('link', { name: '4625', exact: true });
    await expect(eventLinks).toHaveCount(25);
    await expect(page.getByRole('tab', { name: /^Все(?: \d+)?$/ })).toHaveAttribute('aria-selected', 'true');
    await expect(eventLinks.first()).toHaveAttribute('href', /^\/app\/events\/1\?/);
    await expect(page.getByRole('link', { name: 'Проблема №1' })).toHaveAttribute('href', '/app/report/security.problems?id=1&domain=1');
    await page.screenshot({ path: testInfo.outputPath('synthetic-journal.png') });

    await page.goBack();
    await expect(close).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(finding(0)).toBeFocused();
    await openProblem(1);
    await expect(eventButtons).toHaveCount(1);
    // The second problem has queue_attack and keeps the password investigation route.
    await expect(journal).toHaveAttribute('href', '/app/report/events.journal?finding=2&domain=1&hide_open_problem_evidence=off');
    await expect(journal).toBeInViewport({ ratio: 1 });
    await expect(close).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(finding(1)).toBeFocused();
    expect(unexpected).toEqual([]);
  });
}
test('GPO short list shows all eleven policies', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1920, height: 1080 });
  const { unexpected } = await installStandardFixtures(page, 11);
  await page.goto('/app/report/ad.gpo.v2?domain=1');
  const { title } = definitions.get('ad.gpo.v2')!;
  await expect(page.locator('main').getByRole('heading', { level: 1 })).toHaveText(title, { timeout: 30_000 });
  const panel = page.getByRole('tabpanel', { name: 'Политики', exact: true });
  const rows = panel.getByRole('table', { name: title, exact: true }).locator('tbody tr');
  await expect(rows).toHaveCount(11);
  await page.evaluate(async () => { await document.fonts.ready; });
  const measurement = await measureStandard(page);
  const search = panel.getByRole('searchbox', { name: 'Название или GUID', exact: true });
  const filter = panel.getByRole('button', { name: /^Без связей/ });
  await expect(search).toBeVisible();
  await expect(filter).toBeVisible();
  const searchBox = (await search.boundingBox())!;
  const filterBox = (await filter.boundingBox())!;
  expect(searchBox.x + searchBox.width).toBeLessThanOrEqual(filterBox.x);
  expect(Math.max(searchBox.y, filterBox.y)).toBeLessThan(Math.min(searchBox.y + searchBox.height, filterBox.y + filterBox.height));
  console.log(JSON.stringify({ screen: 'ad.gpo.v2', shortList: true, ...measurement }));
  expect(standardViolations(measurement, { ...NOC_STRIP_BUDGET, minimumRows: 11, maxTableTop: 420 })).toEqual([]);
  for (const row of await rows.all()) await expect(row).toBeInViewport({ ratio: 1 });
  expect(await page.evaluate(() => window.scrollY)).toBe(0);
  expect(new URL(page.url()).searchParams.get('domain')).toBe('1');
  expect(unexpected).toEqual([]);
  await page.screenshot({ path: testInfo.outputPath('gpo-11.png') });
});

for (const { width, height } of [{ width: 2560, height: 863 }, { width: 1920, height: 1080 }]) {
  test(`Problems start screen stacks the full-width chart at ${width} × ${height}`, async ({ page }, info) => {
    const { unexpected } = await installStandardFixtures(page, 50, 1, { locale: 'ru', theme: 'light', problemsStart: true });
    await page.route(url => url.pathname === '/api/v2/reports/security.problems/data', route => {
      const result = resultFor(definitions.get('security.problems')!, 50);
      result.series = { queue_counts: { all: 62, open: 50, active: 8, deferred: 2, resolved: 2 } };
      result.items.forEach((item, index) => {
        item.rule_code = 'semantic.qw.password-spray';
        item.queue_attack = {
          accounts: ['operator.one', 'operator.two'], addresses: ['192.0.2.10'],
          address_count: 23, event_count: 247740 + index, successful_sign_in_count: 0,
          first: '2026-11-10T00:00:00Z', last: '2026-11-10T18:01:00Z',
        };
      });
      return route.fulfill({ json: result });
    });
    await page.route(url => url.pathname === '/api/v1/home/summary' && url.searchParams.get('section') === 'trend', route =>
      route.fulfill({ json: {
        bucket: 'hour', from: '2026-11-10T00:00:00Z', to: '2026-11-11T00:00:00Z',
        kinds: [], open_by_severity: { critical: 1, high: 49, medium: 0, low: 0 },
        items: Array.from({ length: 24 }, (_, hour) => ({
          at: new Date(Date.UTC(2026, 10, 10, hour)).toISOString(),
          critical: hour === 0 ? 1 : 0, high: 2, medium: 0, low: 0, kinds: {},
          new_by_severity: { critical: hour === 0 ? 1 : 0, high: 1, medium: 0, low: 0 }, new_by_kind: {},
        })),
      } }));
    await page.setViewportSize({ width, height });
    await page.goto('/app/?domain=1&period=24h');
    const main = page.locator('main');
    const header = main.locator('header').first();
    const title = header.getByRole('heading', { level: 1, name: 'Проблемы' });
    const chart = main.locator('[data-problems-trend]');
    const tabs = main.getByRole('group', { name: 'Виды проблем', exact: true });
    const search = main.getByRole('searchbox', { name: 'Объект, IP, правило…', exact: true });
    const table = main.getByRole('table', { name: 'Проблемы', exact: true });
    await expect(title).toBeVisible({ timeout: 40_000 });
    await expect(chart.getByRole('heading', { name: 'Активные проблемы по часам' })).toBeVisible();
    await expect(chart.locator('.sli-ds-chart__canvas svg')).toBeVisible();
    await expect(table).toBeVisible();
    const actions = [title, header.getByRole('button', { name: 'Предыдущий период' }),
      header.getByText(/^Обновлено /), header.getByRole('button', { name: 'Обновить', exact: true })];
    for (const action of actions) await expect(action).toBeVisible();
    await page.evaluate(async () => { await document.fonts.ready; });
    const headerBox = (await header.boundingBox())!;
    const chartBox = (await chart.boundingBox())!;
    const tabsBox = (await tabs.boundingBox())!;
    const searchBox = (await search.boundingBox())!;
    const tableBox = (await table.boundingBox())!;
    const actionBoxes = await Promise.all(actions.map(async action => (await action.boundingBox())!));
    const bottom = ({ y, height }: { y: number; height: number }) => y + height;
    console.log(JSON.stringify({ width, height, headerBox, chartBox, tabsBox, searchBox, tableTop: tableBox.y, actionBoxes }));
    await page.screenshot({ path: info.outputPath(`problems-${width}x${height}.png`) });
    expect(chartBox.y).toBeGreaterThanOrEqual(bottom(headerBox));
    expect(chartBox.x).toBeCloseTo(headerBox.x, 0);
    expect(chartBox.width).toBeCloseTo(headerBox.width, 0);
    expect(tabsBox.y).toBeGreaterThanOrEqual(bottom(chartBox));
    expect(searchBox.y).toBeCloseTo(tabsBox.y, 0);
    expect(searchBox.x).toBeGreaterThanOrEqual(tabsBox.x + tabsBox.width);
    expect(searchBox.x + searchBox.width).toBeLessThanOrEqual(chartBox.x + chartBox.width);
    expect(tableBox.y).toBeGreaterThanOrEqual(Math.max(bottom(tabsBox), bottom(searchBox)));
    expect(Math.max(...actionBoxes.map(box => box.y))).toBeLessThan(Math.min(...actionBoxes.map(bottom)));
    expect(unexpected).toEqual([]);
  });
}

test('Problems start screen keeps its geometry and filters the queue from a visible critical segment', async ({ page }, info) => {
  const fixture = await installStandardFixtures(page, 8, 1, { locale: 'ru', theme: 'light', problemsStart: true });
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  await page.setViewportSize({ width: 1456, height: 1080 });
  await page.goto('/app/?domain=1&period=custom&from=2026-11-04T00:00:00Z&to=2026-11-11T00:00:00Z');
  await expect(page.getByRole('heading', { level: 1, name: 'Проблемы' })).toBeVisible({ timeout: 40_000 });
  await expect(page.getByRole('table', { name: 'Проблемы' })).toBeVisible();
  const chart = page.locator('[data-problems-trend]');
  const header = chart.locator('[data-trend-heading]');
  const axisSpacing = () => chart.locator('.sli-ds-chart__canvas svg').evaluate(svg => {
    const left = svg.getBoundingClientRect().left;
    const labels = [...svg.querySelectorAll('text')].filter(text => /^\d+$/.test(text.textContent ?? '') &&
      text.getBoundingClientRect().right - left < 36);
    const positions = labels.map(label => label.getBoundingClientRect().top).sort((a, b) => a - b);
    return {
      count: labels.length,
      gap: Math.min(...positions.slice(1).map((top, index) => top - positions[index])),
      lineHeight: Math.max(...labels.map(label =>
        parseFloat(getComputedStyle(label).lineHeight) || label.getBoundingClientRect().height)),
    };
  });
  const criticalSegment = () => chart.locator('.sli-ds-chart__canvas svg').evaluate(node => {
    const rect = [...node.querySelectorAll('path, rect')].map(shape => ({ fill: getComputedStyle(shape).fill, box: shape.getBoundingClientRect() }))
      .find(({ fill, box }) => fill === getComputedStyle(document.querySelector('.sli-ds-shape--critical')!).backgroundColor && box.height >= 3 && box.height < 8 && box.width > 8)?.box;
    return rect ? { x: rect.x + rect.width / 2, y: rect.y + rect.height / 2, height: rect.height } : null;
  });
  for (const width of [1456, 2000]) {
    await page.setViewportSize({ width, height: 1080 });
    await expect(chart.locator('.sli-ds-chart__canvas svg')).toBeVisible();
    const height = (await header.boundingBox())!.height;
    const legendHeight = await chart.locator('.sli-ds-chart__canvas').evaluate(node => node.getBoundingClientRect().height);
    await expect.poll(async () => (await criticalSegment())?.height ?? 0).toBeGreaterThanOrEqual(4);
    const segmentHeight = (await criticalSegment())!.height;
    const severityAxis = await axisSpacing();
    await page.getByRole('button', { name: 'По виду' }).click();
    await expect(chart.getByText('Sign-in after repeated password attempts', { exact: true })).toBeVisible();
    expect((await header.boundingBox())!.height).toBe(height);
    expect(await chart.locator('.sli-ds-chart__canvas').evaluate(node => node.getBoundingClientRect().height)).toBe(legendHeight);
    const kindAxis = await axisSpacing();
    for (const { count, gap, lineHeight } of [severityAxis, kindAxis]) {
      expect(count).toBeGreaterThanOrEqual(4);
      expect(count).toBeLessThanOrEqual(5);
      expect(gap).toBeGreaterThanOrEqual(lineHeight);
    }
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(1);
    console.log(`Problems ${width}px: horizontal overflow ${overflow}px, chart header ${height}px in both modes, critical segment ${segmentHeight}px, minimum Y-axis label gap ${Math.min(severityAxis.gap, kindAxis.gap).toFixed(2)}px (line height ${Math.max(severityAxis.lineHeight, kindAxis.lineHeight).toFixed(2)}px).`);
    await page.getByRole('button', { name: 'По важности' }).click();
    if (width === 1456) {
      await expect(page.getByRole('table', { name: 'Отклонения инфраструктуры' })).toBeVisible();
      await page.mouse.move(0, 0);
      await page.screenshot({ path: info.outputPath('problems-start-data-1456.png'), fullPage: true });
      const segment = (await criticalSegment())!;
      const request = page.waitForRequest(req => {
        const url = new URL(req.url());
        return url.pathname === '/api/v2/reports/security.problems/data'
          && url.searchParams.get('activity_from') === '2026-11-04T00:00:00Z';
      });
      await page.mouse.click(segment.x, segment.y);
      expect(new URL((await request).url()).searchParams.get('activity_to')).toBe('2026-11-05T00:00:00Z');
      await expect(page.getByRole('button', { name: '04.11 ×' })).toBeVisible();
      await expect(page.getByRole('table', { name: 'Проблемы' }).locator('tbody > tr')).toHaveCount(2);
      await page.mouse.move(0, 0);
      await page.screenshot({ path: info.outputPath('problems-start-day-1456.png'), fullPage: true });
      await page.getByRole('button', { name: '04.11 ×' }).click();
    }
  }
  expect(errors).toEqual([]);
  expect(fixture.unexpected).toEqual([]);
});

for (const link of ['/app/report/security.problems?id=1', '/app/report/security.problems?problem=2&domain=1&return_to=%2Fapp%2Freport%2Fsecurity.events.chains']) {
  test(`old alert and domain change address opens the linked problem (${link})`, async ({ page }) => {
    await installStandardFixtures(page, 8);
    await page.goto(link);
    const original = new URL(link, 'http://127.0.0.1:4173');
    await expect(page.locator('[data-problem-card]')).toBeVisible();
    const destination = new URL(page.url());
    expect(destination.pathname).toBe('/app/');
    for (const [key, value] of original.searchParams) expect(destination.searchParams.get(key)).toBe(value);
  });
}

test('a long problem title wraps and keeps the card actions on a narrow screen', async ({ page }) => {
  await installStandardFixtures(page, 8);
  await page.setViewportSize({ width: 908, height: 900 });
  await page.goto('/app/report/security.problems?id=1');
  const header = page.locator('[data-problem-card] .sli-ds-header__row');
  await expect(header).toBeVisible();
  const right = await header.evaluate(row => {
    row.querySelector('h1')!.textContent = 'Учётную запись добавили в группу администраторов домена и сразу использовали для входа';
    return Math.max(...[row, ...row.querySelectorAll('h1, button, a')].map(node => node.getBoundingClientRect().right));
  });
  expect(right).toBeLessThanOrEqual(await page.evaluate(() => document.documentElement.clientWidth));
});

test('computer checks: a short list fits without data commentary', async ({ page }, testInfo) => {
  const { unexpected } = await installStandardFixtures(page, 6);
  await page.goto('/app/report/ad.computers.v6?tab=checks');
  await expect(page.locator('main').getByRole('heading', { level: 1 })).toHaveText(definitions.get('ad.computers.v6')!.title, { timeout: 30_000 });
  await expect(page.locator('main .sli-ds-review-list__item')).toHaveCount(6);
  await expect(page.locator('main').getByRole('tablist')).toHaveCount(1);
  await expect(page.locator('main').getByRole('tab', { name: 'Требуют проверки', selected: true })).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  const measurements = await measureStandard(page);
  console.log(JSON.stringify({ screen: 'ad.computers.v6', dataset: 'short-list', ...measurements }));
  expect(standardViolations(measurements, 6)).toEqual([]);
  expect(unexpected).toEqual([]);
  const screenshot = testInfo.outputPath('computers-after.png');
  await page.screenshot({ path: screenshot });
  await testInfo.attach('computers-after.png', { path: screenshot, contentType: 'image/png' });
});

test('expanded domain change details fit their facts and scroll on a short screen', async ({ page }, testInfo) => {
  const { unexpected } = await installStandardFixtures(page, 3);
  await page.setViewportSize({ width: 1920, height: 1080 });
  await page.goto('/app/report/security.events.chains');
  await page.locator('main tbody tr').first().click();
  await page.getByRole('button', { name: 'Развернуть детали' }).click();
  const panel = page.getByRole('dialog');
  const body = panel.locator('.sli-ds-drawer__body');
  const footer = panel.locator('.sli-ds-drawer__footer');
  await expect(footer).toBeInViewport({ ratio: 1 });
  await page.screenshot({ path: testInfo.outputPath('expanded-domain-change.png') });
  const unusedHeight = await body.evaluate(element => {
    const lastFact = element.lastElementChild!.getBoundingClientRect();
    return element.getBoundingClientRect().bottom - lastFact.bottom - parseFloat(getComputedStyle(element).paddingBottom);
  });
  expect(unusedHeight).toBeLessThanOrEqual(1);

  await page.setViewportSize({ width: 1920, height: 260 });
  await expect(footer).toBeInViewport({ ratio: 1 });
  expect(await body.evaluate(element => element.scrollHeight > element.clientHeight)).toBe(true);
  await panel.getByRole('button', { name: 'Вернуть детали в панель' }).click();
  await expect(page.getByRole('button', { name: 'Развернуть детали' })).toBeVisible();
  expect(unexpected).toEqual([]);
});

test('computer inventory drawer fits at 1920 and 2560', async ({ page }, testInfo) => {
  const { unexpected } = await installStandardFixtures(page, 16, 1, { locale: 'ru', theme: 'light', computerObjects: true });
  for (const width of [1920, 2560]) {
    await page.setViewportSize({ width, height: 1080 });
    await page.goto('/app/report/ad.computers.v6?tab=computers&domain=1');
    const table = page.getByRole('table', { name: 'Все компьютеры' });
    const computer = page.getByRole('link', { name: 'Объект 1', exact: true });
    await table.getByRole('row').filter({ has: computer }).press('Enter');
    const card = page.getByRole('dialog', { name: 'Объект 1' });
    await expect(card).toBeVisible();
    await expect(card).toHaveAttribute('aria-modal', 'true');
    const list = await table.boundingBox();
    const detail = await card.boundingBox();
    expect(list).not.toBeNull();
    expect(detail).not.toBeNull();
    expect(detail!.x).toBeGreaterThan(list!.x);
    expect(detail!.x + detail!.width).toBeCloseTo(width, 0);
    expect(detail!.y).toBeGreaterThanOrEqual(0);
    expect(detail!.y + detail!.height).toBeLessThanOrEqual(1080);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBe(0);
    const expand = card.getByRole('link', { name: 'Открыть карточку компьютера' });
    await expect(expand).toBeInViewport({ ratio: 1 });
    const href = await expand.getAttribute('href');
    expect(href).not.toBeNull();
    await expect(computer).toHaveAttribute('href', href!);
    const entity = new URL(href!, page.url());
    expect(entity.pathname).toBe('/app/entities/1');
    const returnTo = new URL(entity.searchParams.get('return_to')!, page.url());
    expect(returnTo.pathname).toBe('/app/report/ad.computers.v6');
    expect(returnTo.searchParams.get('tab')).toBe('computers');
    expect(returnTo.searchParams.get('domain')).toBe('1');
    await page.screenshot({ path: testInfo.outputPath(`computer-inventory-${width}.png`) });
    console.log(JSON.stringify({ width, list, detail }));
    await page.keyboard.press('Escape');
    await expect(card).toBeHidden();
  }
  expect(unexpected).toEqual([]);
});

test('measurement detects a banner and paragraph above the table', async ({ page }) => {
  await page.setContent(`<style>body { margin: 0 } table { border-collapse: collapse; width: 100% } tr { height: 28px }</style>
    <main><details><summary>Подробнее</summary><p>No data. Не оценено. Evidence.</p></details>
    <div hidden><p>Нет данных</p></div><p style="display:none">Not confirmed</p>
    <table><thead><tr><th>Объект</th></tr></thead><tbody>${'<tr><td>example.test</td></tr>'.repeat(60)}</tbody></table></main>`);
  expect(standardViolations(await measureStandard(page))).toEqual([]);
  await page.locator('table').evaluate(table => {
    table.insertAdjacentHTML('beforebegin', '<div class="sli-ds-state--banner">Источник отстаёт</div><p>Not proven</p><div class="sli-ds-callout">Проверьте источник</div>');
  });
  const measurement = await measureStandard(page);
  expect(measurement.bannersAboveTable).toBe(1);
  expect(measurement.paragraphsAboveTable).toBe(1);
  expect(measurement.calloutsAboveTable).toBe(1);
  expect(measurement.forbiddenText).toEqual(['not proven']);
  expect(standardViolations(measurement)).toEqual(expect.arrayContaining([
    'bannersAboveTable: 1', 'paragraphsAboveTable: 1', 'calloutsAboveTable: 1', 'forbiddenText: not proven',
  ]));
});

for (const locale of ['ru', 'en']) {
  for (const width of [1440, 1920, 2560]) {
    test('AD state details at ' + width + ' (' + locale + ')', async ({ page }, testInfo) => {
      await page.setViewportSize({ width, height: width === 1440 ? 900 : 1080 });
      const { unexpected } = await installStandardFixtures(page, 0, 1, { locale, theme: 'dark' });
      const russian = locale === 'ru';
      const title = russian ? 'Регистрация контроллера в DNS' : 'Controller registration in DNS';
      const host = 'dc01.example.test';
      const value = russian ? 'Нет записи в DNS' : 'Not in DNS';
      const condition = russian ? 'Контроллер зарегистрирован в DNS' : 'Controller is registered in DNS';
      const definition = definitions.get('ad.infrastructure')!;
      const reportPath = '/api/v2/reports/ad.infrastructure';
      const current = {
        row_id: '7:dc.dns', control_id: 'dc.dns', entity_id: 7, entity_name: host,
        entity_type: 'domain_controller', label: title, domain_id: 1, domain_name: 'example.test',
        actual_value: 'failed', expected_condition: condition, qualification: 'failed', observed_at_utc: observed,
        authority: 'collector_diagnostic', source_section: 'domain_health', category: 'dns',
        basis: { source: 'microsoft', title: 'Microsoft Learn: Verify that SRV DNS records have been created',
          url: 'https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/verify-srv-dns-records-have-been-created',
          excerpt: 'Active Directory creates its SRV records in the following folders' },
        finding: russian ? 'DNS не возвращает запись _ldap._tcp.dc._msdcs.example.test для dc01.example.test.'
          : 'DNS does not return the _ldap._tcp.dc._msdcs.example.test record for dc01.example.test.',
        threat: russian ? 'Компьютеры домена не находят контроллер: вход в домен и групповые политики не работают.'
          : 'Domain computers cannot find the controller, so domain sign-in and Group Policy do not work.',
        action: russian ? 'На dc01 выполните nltest /dsregdns, затем проверьте запись: nslookup -type=SRV _ldap._tcp.dc._msdcs.example.test.'
          : 'On dc01, run nltest /dsregdns, then check the record with nslookup -type=SRV _ldap._tcp.dc._msdcs.example.test.',
      };
      const ldap = {
        row_id: '17:domain.ldap_signing', control_id: 'domain.ldap_signing',
        label: russian ? 'Требование подписывания LDAP' : 'LDAP signing requirement',
        entity_type: 'domain', entity_id: 17, entity_name: 'example.test', actual_value: 'not_collected', category: 'policies',
        expected_condition: russian ? 'Требовать подпись' : 'Require signing', qualification: 'not_evaluated',
      };
      const passed = [
        { control_id: 'dc.connectivity', label: russian ? 'Связность контроллера домена' : 'Controller connectivity',
          actual_value: 'passed', expected_condition: russian ? 'Отвечает' : 'Responding' },
        { control_id: 'dc.services', label: russian ? 'Обязательные службы' : 'Required services',
          actual_value: 'passed', expected_condition: russian ? 'Работают' : 'Running' },
        { control_id: 'dc.operating_system', label: russian ? 'Операционная система контроллера' : 'Controller operating system',
          actual_value: 'Windows Server 2022', actual_text: 'Windows Server 2022', expected_condition: russian ? 'Поддерживается' : 'Supported' },
      ].map(check => ({ ...check, row_id: '7:' + check.control_id, entity_type: 'domain_controller',
        entity_name: host, entity_id: 7, category: 'domain_controllers', qualification: 'passed' }));
      await page.route(url => url.pathname === reportPath + '/data' && url.searchParams.get('tab') === 'controls',
        route => route.fulfill({ json: { ...resultFor(definition, 0), state: 'ok',
          items: [current, ldap, ...passed], filtered_count: passed.length + 2 } }));

      await page.goto('/app/report/ad.infrastructure?domain=1');
      const main = page.locator('main');
      await expect(main.getByRole('heading', { level: 1 })).toBeVisible();
      await expect(main.getByRole('tab')).toHaveCount(0);
      await expect(main.locator('.sli-ds-table__toolbar input[type=search]')).toBeVisible();
      const parameter = main.getByRole('table').getByRole('button', { name: title, exact: true });
      const scroll = page.locator('main .sli-ds-table__scroll').first();
      await expect(parameter).toBeVisible();
      const fullWidth = (await scroll.boundingBox())!.width;
      await parameter.press('Enter');
      await expect(parameter).toHaveAttribute('aria-expanded', 'true');
      const details = page.getByRole('dialog', { name: title + ' · ' + host });
      const parameterRow = parameter.locator('xpath=ancestor::tr');
      await expect(parameterRow.getByRole('cell', { name: value, exact: true })).toBeVisible();
      await expect(parameterRow.getByRole('cell', { name: condition, exact: true })).toBeVisible();
      await expect(details.getByText(condition, { exact: true })).toBeVisible();
      await expect(details.getByRole('link', { name: current.basis.title })).toHaveAttribute('href', current.basis.url);
      await expect(page.locator('tr[data-detail]')).toHaveCount(0);
      expect(await scroll.evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(1);
      const listBounds = (await scroll.boundingBox())!;
      const panelBounds = (await details.boundingBox())!;
      expect(listBounds.width).toBeLessThan(fullWidth);
      expect(panelBounds.x).toBeGreaterThanOrEqual(listBounds.x + listBounds.width);
      expect(Math.abs(panelBounds.y - listBounds.y)).toBeLessThanOrEqual(1);
      expect(panelBounds.x + panelBounds.width).toBeLessThanOrEqual(width + 1);
      expect(await details.evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(1);
      const screenshot = testInfo.outputPath('ad-state-dns.png');
      await page.screenshot({ path: screenshot });
      await testInfo.attach('ad-state-dns.png', { path: screenshot, contentType: 'image/png' });

      await page.keyboard.press('Escape');
      await expect(parameter).toHaveAttribute('aria-expanded', 'false');
      await expect(details).toHaveCount(0);

      const ldapCheck = page.getByRole('button', { name: russian ? ldap.label : 'LDAP signing requirement', exact: true });
      const ldapCondition = russian ? ldap.expected_condition : 'Require signing';
      const ldapRow = ldapCheck.locator('xpath=ancestor::tr');
      await expect(ldapRow.getByRole('cell', { name: ldapCondition, exact: true })).toBeVisible();
      await expect(ldapRow.getByRole('cell', { name: russian ? 'Не собрано' : 'Not collected', exact: true })).toBeVisible();
      await ldapCheck.press('Enter');
      await expect(ldapCheck).toHaveAttribute('aria-expanded', 'true');
      const ldapPanel = page.getByRole('dialog');
      await expect(ldapPanel.getByText(ldapCondition, { exact: true })).toBeVisible();
      await expect(ldapPanel.getByRole('heading', { name: russian ? 'Что сделать' : 'What to do' })).toHaveCount(0);

      expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
      expect(unexpected).toEqual([]);
    });
  }
}

test('Journal overview fits at 1456 px with its histogram and collapsed problem', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1456, height: 900 });
  const { unexpected } = await installStandardFixtures(page, 1, 2, { locale: 'ru', theme: 'light' });
  await page.route(url => url.pathname === '/api/v2/reports/events.journal/data', async route => {
    const result = resultFor(definitions.get('events.journal')!, 2);
    result.window = { from_utc: '2026-11-10T02:00:00Z', to_utc_exclusive: '2026-11-10T14:00:00Z' };
    result.journal_change_count = 2;
    result.journal_counts = { all: 1, authentication: 5001, failures: 5000, service: 0 };
    result.histogram = { interval: 'hour', buckets: Array.from({ length: 12 }, (_, n) => ({
      at: new Date(Date.UTC(2026, 10, 10, n + 2)).toISOString(), success: 2 + n, failure: n === 10 ? 5000 : (n * 31) % 170,
    })) };
    result.items = [
      { time_created_utc: '2026-11-10T12:30:00Z', first_seen_utc: '2026-11-10T12:02:00Z', last_seen_utc: '2026-11-10T12:30:00Z',
        summary_key: '9'.repeat(64), event_count: 5000,
        journal_problem: { id: 42, title: 'Подбор пароля к test.operator', severity: 'high', address_count: 40 } },
      { id: 1, event_id: 4624, time_created_utc: observed, title_text: 'Вход пользователя', journal_account: 'test.operator',
        journal_computer: 'dc01.example.test', journal_address: '192.0.2.20', journal_result: 'success' },
    ];
    await route.fulfill({ json: result });
  });
  await page.goto('/app/report/events.journal?domain=1');
  await expect(page.getByRole('heading', { name: 'Журнал событий' })).toBeVisible({ timeout: 30_000 });
  const chart = page.getByRole('img', { name: /События по часам/ });
  await expect(chart.locator('svg')).toBeVisible();
  await expect(page.getByRole('link', { name: 'Проблема №42 →' })).toBeVisible();
  await expect(page.getByText('Исходные события об изменениях в домене за период · 2', { exact: true })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Открыть отчёт об изменениях →' })).toBeVisible();
  await expect(page.getByRole('checkbox', { name: 'Показать попытки проблем' })).toBeVisible();
  const geometry = await page.evaluate(() => ({
    viewport: document.documentElement.clientWidth, document: document.documentElement.scrollWidth,
    chart: document.querySelector('.sli-ds-chart__canvas')?.getBoundingClientRect().height,
    scrollableTables: Array.from(document.querySelectorAll('.sli-ds-table__scroll')).filter(node => node.scrollWidth > node.clientWidth + 1).length,
  }));
  expect(geometry).toEqual({ viewport: 1456, document: 1456, chart: 120, scrollableTables: 0 });
  expect(unexpected).toEqual([]);
  await testInfo.attach('journal-geometry.json', { body: JSON.stringify(geometry), contentType: 'application/json' });
  await page.screenshot({ path: testInfo.outputPath('journal-overview-1456.png') });
});

for (const locale of ['ru', 'en'] as const) {
  for (const width of [1000, 1366, 1600]) {
    test(`Journal additional filters keep visible labels and restore values ${locale} ${width}`, async ({ page }, info) => {
      await page.setViewportSize({ width, height: 900 });
      await installStandardFixtures(page, 60, 1, { locale, theme: 'light' });
      const ru = locale === 'ru';
      const fields = [
        ['source_ip', ru ? 'IP источника' : 'Source IP', '192.0.2.10'],
        ['computer', ru ? 'Компьютер' : 'Computer', 'dc01.example.test'],
        ['event_code', ru ? 'Код события' : 'Event ID', '4625'],
      ] as const;
      const requests: URL[] = [];
      page.on('request', request => {
        const url = new URL(request.url());
        if (url.pathname === '/api/v2/reports/events.journal/data') requests.push(url);
      });
      const checkFilters = async (active: boolean) => {
        const read = (url: URL) => fields.map(([key]) => url.searchParams.get(key));
        const expected = fields.map(([, , value]) => active ? value : null);
        await expect.poll(() => read(new URL(page.url()))).toEqual(expected);
        await expect.poll(() => requests.length && read(requests.at(-1)!)).toEqual(expected);
      };
      await page.goto('/app/report/events.journal?domain=1');
      await expect(page.getByRole('heading', { name: ru ? 'Журнал событий' : 'Event journal' })).toBeVisible({ timeout: 30_000 });
      const primary = page.getByPlaceholder(ru ? 'Учётная запись, компьютер, адрес, событие' : 'Account, computer, address, event');
      await expect(primary).toBeVisible();
      expect(await primary.evaluate((input: HTMLInputElement) => input.labels![0].offsetHeight)).toBe(1);
      await page.getByText(ru ? 'Ещё фильтры' : 'More filters', { exact: true }).click();
      const popover = page.locator('.sli-ds-filters__popover');
      const checkLabels = async () => {
        for (const [, name] of fields) {
          const input = popover.getByRole('searchbox', { name, exact: true });
          const label = popover.getByText(name, { exact: true });
          await expect(input).toHaveAttribute('placeholder', '');
          await expect(label).toHaveAttribute('for', await input.getAttribute('id') as string);
          await expect(label).toBeInViewport({ ratio: 1 });
          const box = await label.evaluate(el => ({
            height: el.getBoundingClientRect().height, clip: getComputedStyle(el).clip,
            fits: el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight,
          }));
          expect(box.height).toBeGreaterThan(1);
          expect(box.clip).toBe('auto');
          expect(box.fits).toBe(true);
        }
      };
      await checkLabels();
      for (const [, name, value] of fields) await popover.getByRole('searchbox', { name, exact: true }).fill(value);
      await popover.getByRole('button', { name: ru ? 'Применить' : 'Apply' }).click();
      await checkFilters(true);
      await checkLabels();
      await info.attach('journal-filters', { body: await page.screenshot(), contentType: 'image/png' });
      requests.length = 0;
      await page.reload();
      await checkFilters(true);
      for (const [, name, value] of fields) await expect(popover.getByRole('searchbox', { name, exact: true })).toHaveValue(value);
      await popover.getByRole('button', { name: ru ? 'Сбросить' : 'Reset' }).click();
      await checkFilters(false);
    });
  }
}

test('Grouped journal attempts fit in the Event cell with their event code', async ({ page }, info) => {
  await page.setViewportSize({ width: 1920, height: 844 });
  const { unexpected } = await installStandardFixtures(page, 1, 1);
  await page.route(url => url.pathname === '/api/v2/reports/events.journal/data', route => {
    const result = resultFor(definitions.get('events.journal')!, 1);
    result.items = [{
      event_id: 4625, event_count: 2647, summary_key: '4'.repeat(64), day: '2026-11-10',
      time_created_utc: observed, last_seen_utc: observed, first_seen_utc: '2026-11-10T11:30:00Z',
      journal_failed_logon_count: true, journal_address: '192.0.2.10', journal_result: 'failure',
    }];
    return route.fulfill({ json: result });
  });
  await page.goto('/app/report/events.journal?domain=1');
  await expect(page.getByRole('heading', { name: 'Журнал событий' })).toBeVisible({ timeout: 40_000 });
  const attempt = page.getByText(/^2\s647 попыток под несуществующими именами$/);
  const cell = page.getByRole('cell').filter({ has: attempt });
  await expect(cell).toBeVisible();
  await expect(cell).not.toContainText('192.0.2.10');
  await expect(page.getByRole('cell').filter({ hasText: '192.0.2.10' })).toBeVisible();
  const visibleText = async (element: typeof attempt) => {
    const overflow = await element.evaluate(node => node.scrollWidth - node.clientWidth);
    expect(overflow).toBeLessThanOrEqual(1);
  };
  await visibleText(attempt);
  await visibleText(cell.getByText('4625', { exact: true }));
  await page.screenshot({ path: info.outputPath('journal-attempts-1920x844.png') });
  expect(unexpected).toEqual([]);
});

test('Earlier journal events show the account and source reported by Windows', async ({ page }, testInfo) => {
  await page.setViewportSize({ width: 1920, height: 1080 });
  const { unexpected } = await installStandardFixtures(page, 1, 2);
  await page.route(url => url.pathname === '/api/v2/reports/events.journal/data', async route => {
    const earlier = new URL(route.request().url()).searchParams.has('before');
    const result = resultFor(definitions.get('events.journal')!, 1);
    result.window = { from_utc: '2026-11-10T11:00:00Z', to_utc_exclusive: '2026-11-10T13:00:00Z' };
    result.items = [earlier
      ? { id: 42, event_id: 4625, time_created_utc: '2026-11-10T11:59:00Z', title_text: 'Отказ входа',
          journal_account: 'test.operator', journal_workstation: 'ws.example.test', journal_result: 'failure' }
      : { id: 1, event_id: 4624, time_created_utc: observed, title_text: 'Вход пользователя' }];
    await route.fulfill({ json: result });
  });
  await page.goto('/app/report/events.journal?domain=1');
  await page.getByText('Вход пользователя', { exact: true }).click();
  const table = page.getByRole('table', { name: 'Перед этим событием' });
  await expect(table.getByRole('cell', { name: 'test.operator' })).toBeVisible();
  await expect(table.getByRole('cell', { name: 'ws.example.test' })).toBeVisible();
  await testInfo.attach('earlier-event-context.png', { body: await page.screenshot(), contentType: 'image/png' });
  expect(unexpected).toEqual([]);
});

test('AD settings and working hours are reachable from their entry points', async ({ page }, testInfo) => {
  const evidence = process.env.SLI_UX1_SCREENSHOTS;
  const { unexpected } = await installStandardFixtures(page, 0, 1, { locale: 'ru', theme: 'light', settings: true });
  const report = definitions.get('ad.infrastructure')!;
  await page.route(url => url.pathname === '/api/v2/reports/ad.infrastructure/data' && url.searchParams.get('tab') === 'controls', route => route.fulfill({ json: {
    ...resultFor(report, 0), state: 'ok', items: [{ row_id: 'password-age', control_id: 'password.maximum_age', entity_type: 'password_policy',
      domain_id: 1, domain_name: 'example.test', label: 'Максимальный возраст пароля', actual_value: '100.00:00:00',
      expected_condition: '≤ 90 дней', qualification: 'failed', authority: 'report_rule_v1', observed_at_utc: observed },
    { row_id: 'ldap-signing', control_id: 'domain.ldap_signing', entity_type: 'domain', entity_name: 'example.test',
      label: 'Подписывание LDAP', actual_text: 'Обязательно', expected_condition: 'Подписывание обязательно',
      qualification: 'passed', authority: 'report_rule_v1', observed_at_utc: observed }],
  } }));
  const capture = async (name: string) => {
    const widths = [];
    for (const width of [1440, 1024]) {
      await page.setViewportSize({ width, height: 900 });
      const scroll = await page.evaluate(() => document.documentElement.scrollWidth);
      expect(scroll).toBeLessThanOrEqual(width + 1);
      widths.push({ viewport: width, document: scroll });
    }
    await testInfo.attach(`${name}.json`, { body: JSON.stringify(widths), contentType: 'application/json' });
    await page.setViewportSize({ width: 1440, height: 900 });
    if (evidence) await page.screenshot({ path: `${evidence}/after-${name}.png`, fullPage: true });
  };
  await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname === '/api/v1/ui/bootstrap'),
    page.goto('/app/report/ad.infrastructure?domain=1'),
  ]);
  await expect(page.getByRole('cell', { name: /≤ 90 дней/ })).toBeVisible();
  await capture('ad-state');
  await page.getByRole('link', { name: 'Изменить порог' }).click();
  await expect(page.getByRole('spinbutton', { name: /Максимальный возраст пароля/ })).toBeFocused({ timeout: 15_000 });
  await expect(page.getByRole('tab', { name: 'Проверки', selected: true })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Active Directory', exact: true })).toHaveAttribute('aria-current', 'page');
  await capture('ad-settings');
  await page.goto('/app/platform-settings', { waitUntil: 'commit' });
  await expect(page).toHaveURL(/\/app\/admin\/plugins\/sli\.ad\?tab=settings$/);
  await expect(page.getByRole('tab', { name: 'Проверки', selected: true })).toBeVisible();
  await page.goto('/app/settings#working-time');
  await expect(page.getByRole('heading', { name: 'Общие' })).toBeVisible();
  await expect(page.getByRole('button', { name: /Часовой пояс/ })).toHaveText('UTC+7 (как на сервере)');
  const workingHours = page.getByRole('region', { name: 'Рабочее время' });
  await expect(workingHours).toBeFocused();
  await expect(workingHours.getByRole('textbox', { name: 'Начало' })).toHaveValue('09:00');
  await capture('general-settings');
  expect(unexpected).toEqual([]);
});

for (const locale of ['ru', 'en'] as const) {
  test(`module check rows and pending edits at desktop widths (${locale})`, async ({ page }) => {
    const output = process.env.SLI_MODULE_CHECKS_SCREENSHOTS;
    await installStandardFixtures(page, 0, 1, { locale, theme: 'dark', settings: true });
    const sid = 'S-1-5-21-100000001-200000002-300000003-1202';
    const modules = [
      { id: 'sli.ad', screen: 'ad', edit: async () => { await page.getByRole('spinbutton').first().fill('150'); } },
      { id: 'sli.file-audit', screen: 'file-servers', edit: async () => {
        await page.getByRole('button', { name: locale === 'ru' ? '+ Добавить' : '+ Add', exact: true }).click();
        await page.getByRole('combobox').fill('Irina');
        await page.getByRole('option', { name: 'Irina Petrova (i.petrova)' }).click();
      } },
      { id: 'sli.workstations', screen: 'workstations', edit: async () => {
        await page.getByRole('tabpanel').getByRole('listitem').getByRole('switch').press('Space');
        await page.getByRole('dialog').getByRole('button', { name: locale === 'ru' ? 'Выключить' : 'Disable', exact: true }).click();
      } },
    ];
    await page.route(url => url.pathname === '/api/v1/plugins', route => route.fulfill({ json: {
      can_manage: true, items: modules.map(({ id }) => ({
        plugin_id: id, installed: true, enabled: true, configured: true, component_runtime: 'running',
        status: { state: 'working', last_data_at: observed },
      })),
    } }));
    page.on('dialog', dialog => void dialog.accept());
    for (const { id, screen, edit } of modules) {
      const declaration = readJson(`../../../config/plugin_settings_schema/${id}.settings.json`);
      const rules = declaration.rules.flatMap((rule: { rule_id: string }) => {
        if (id === 'sli.ad' && rule.rule_id === 'distributed_password_spray') return [
          { rule_id: 'live_spray', name: 'pluginPage.checks.liveSprayLabel', settings: [], core_settings: [],
            problem: { rule_code: 'semantic.qw.password-spray', file_check: null } },
          { rule_id: 'live_brute', name: 'pluginPage.checks.liveBruteLabel', settings: [], core_settings: [],
            problem: { rule_code: 'semantic.qw.password-brute-force', file_check: null } },
          { ...rule, problem: null },
        ];
        if (id === 'sli.file-audit') {
          if (rule.rule_id === 'file-audit.broad-write')
            return [{ ...rule, problem: { rule_code: 'semantic.qw.file-acl-broad-write', file_check: null } }];
          if (rule.rule_id === 'file-audit.mass-write' || rule.rule_id === 'file-audit.mass-delete')
            return [{ ...rule, problem: { rule_code: 'semantic.qw.file-ransom',
              file_check: rule.rule_id === 'file-audit.mass-write' ? 'write' : 'delete' } }];
        }
        return [{ ...rule, problem: null }];
      });
      const values = Object.fromEntries(Object.entries(declaration.settings.properties)
        .map(([key, node]) => [key, (node as { default: unknown }).default]));
      if (id === 'sli.ad') values['ad.service_account_exceptions'] = [sid];
      if (id === 'sli.workstations') values['workstations.logon_policy'] = { version: 1, policies: [{
        scope: { kind: 'station', station_id: 'fixture-station' }, weekdays: [0, 1, 2, 3, 4],
        start: '09:00', end: '18:00', timezone: 'UTC', include_cached_interactive: false,
      }] };
      await page.route(url => url.pathname === `/api/plugins/${id}/settings`, route => route.fulfill({ json: {
        plugin_id: id, schema: declaration.settings, rules, values, sources: {},
      } }));
      await page.route(/\/api\/v2\/reports\/ad\.users\.v2\/data\?/, route => route.fulfill({ json: {
        ...resultFor(definitions.get('ad.users.v2')!, 0), state: 'ok',
        items: [{ sid, display_name: 'Irina Petrova', sam: 'i.petrova' }],
      } }));
      await page.route(/\/api\/v1\/admin\/agents\/file-audit\/accounts/, route => route.fulfill({ json: { items: [] } }));
      await page.route(/\/api\/v2\/reports\/security\.problems\/data\?/, route => route.fulfill({ json: {
        ...resultFor(definitions.get('security.problems')!, 0), state: 'ok', filtered_count: 2,
      } }));
      await page.goto(`/app/admin/plugins/${id}?tab=rules`);
      const panel = page.getByRole('tabpanel');
      await panel.waitFor({ timeout: 15_000 });
      const rows = panel.getByRole('listitem');
      const save = panel.getByRole('button', { name: locale === 'ru' ? 'Сохранить' : 'Save', exact: true });
      await expect(rows.first()).toBeVisible();
      if (id === 'sli.ad') {
        const spray = panel.getByRole('listitem', {
          name: locale === 'ru' ? 'Перебор паролей по разным учётным записям' : 'Password guessing across accounts',
          exact: true,
        });
        await expect(spray.getByRole('switch')).toHaveCount(0);
        const problems = spray.getByRole('link', {
          name: locale === 'ru' ? 'Открытых проблем: 2' : 'Open problems: 2', exact: true,
        });
        await expect(problems).toBeVisible();
        await expect(problems).toHaveAttribute('href', /[?&]rule_code=semantic\.qw\.password-spray&/);
      }
      if (id === 'sli.file-audit') await expect(panel.getByRole('link', { name: /09:00–18:00/ })).toBeVisible();
      for (const state of ['normal', 'changed']) {
        if (state === 'changed') await edit();
        for (const width of [1024, 1440]) {
          await page.setViewportSize({ width, height: 900 });
          const geometry = await rows.evaluateAll(nodes => ({
            rows: nodes.map(node => node.getBoundingClientRect().height),
            fields: nodes.flatMap(node => [...node.querySelectorAll('input[type="number"]')].map(input => {
              const rect = input.getBoundingClientRect();
              return { width: rect.width, height: rect.height };
            })),
            width: document.documentElement.scrollWidth,
          }));
          expect(new Set(geometry.rows).size).toBe(1);
          expect(geometry.width).toBeLessThanOrEqual(width);
          expect(geometry.fields.every(field => field.height === 32 && field.width === 64)).toBe(true);
          if (state === 'changed') await expect(save).toBeInViewport();
          else await expect(save).toHaveCount(0);
          console.log(locale, screen, state, width, JSON.stringify(geometry));
        }
        if (output) await page.screenshot({ path: `${output}/${screen}-${locale}-${state}.png` });
      }
    }
  });
}

for (const locale of ['en', 'ru']) {
  test(`General settings keeps one aligned form and a sticky save bar (${locale})`, async ({ page }, testInfo) => {
    const ru = locale === 'ru';
    const { unexpected } = await installStandardFixtures(page, 0, 1, { locale, theme: 'dark', settings: true });
    await page.goto('/app/settings');
    const save = page.getByRole('button', { name: ru ? 'Сохранить' : 'Save', exact: true });
    const end = page.getByRole('textbox', { name: ru ? 'Конец' : 'End time' });
    await expect(end).toBeEnabled();
    await expect(page.locator('#main').getByRole('link', { name: ru ? 'Файловые серверы' : 'File servers' })).toBeVisible();
    await expect(save).toHaveCount(0);
    const measure = () => page.locator('.sli-ds-form__rows').evaluate(form => {
      const box = (element: Element) => element.getBoundingClientRect();
      const rows = Array.from(form.children, row => ({
        height: box(row).height, label: box(row.children[0]).width,
        control: box(row.querySelector('.sli-ds-select__trigger') ?? row.children[1]).left,
      }));
      const heights = Array.from(form.querySelectorAll('.sli-ds-segment, .sli-ds-select__trigger, input[type="text"]'), item => box(item).height);
      return { width: box(form).width, scroll: document.documentElement.scrollWidth, rows, heights };
    });
    const geometry = [];
    for (const width of [1440, 1024, 390]) {
      await page.setViewportSize({ width, height: 900 });
      const result = await measure();
      expect(result.scroll).toBeLessThanOrEqual(width + 1);
      expect(result.width).toBeLessThanOrEqual(1100);
      expect(result.heights.every(height => height === 32)).toBe(true);
      if (width === 1440) {
        expect(result.rows).toEqual(result.rows.map(() => ({ height: 56, label: 220, control: result.rows[0].control })));
      }
      geometry.push({ width, ...result });
    }
    await testInfo.attach('general-settings-geometry.json', { body: JSON.stringify(geometry), contentType: 'application/json' });
    await page.setViewportSize({ width: 1440, height: 900 });
    const evidence = process.env.SLI_GENERAL_SETTINGS_SCREENSHOTS;
    if (evidence) await page.screenshot({ path: `${evidence}/general-${locale}-normal.png` });
    await end.fill('19:00');
    await expect(save).toBeVisible();
    await expect(page.getByRole('button', { name: ru ? 'Вернуть 18:00' : 'Revert to 18:00' })).toBeVisible();
    const bar = page.locator('.sli-ds-form__save-bar');
    await expect(bar.getByRole('status')).toHaveText(ru ? 'Изменено: 1' : 'Changed: 1');
    await expect(bar).toHaveCSS('position', 'sticky');
    for (const width of [1024, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      await expect(save).toBeInViewport();
    }
    if (evidence) await page.screenshot({ path: `${evidence}/general-${locale}-changed.png` });
    await page.getByRole('button', { name: ru ? 'Отменить' : 'Cancel', exact: true }).click();
    await expect(end).toHaveValue('18:00');
    await expect(save).toHaveCount(0);
    expect(unexpected).toEqual([]);
  });
}

test('shared navigation and reports fit a 1366 × 768 desktop', async ({ page }) => {
  await page.setViewportSize({ width: 1366, height: 768 });
  await installStandardFixtures(page, 8);
  for (const { key } of screens) {
    if (key === 'security.problems') continue;
    await page.goto('/app/report/' + key);
    await expect(page.locator('main h1').first()).toBeVisible();
    await expect(page.locator('main tbody tr, main .sli-ds-review-list__item').first()).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth), key).toBe(1366);
    expect(await page.locator('.sli-ds-shell__nav a, .sli-ds-shell__topbar').evaluateAll(elements =>
      elements.filter(el => el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1)
        .map(el => el.textContent)), key).toEqual([]);
  }
});
