package server

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// pageStub stands in for the browser: every element takes what the page sets
// on it, and fetch answers from replies, by url or by method and url (a
// missing one answers 500).
const pageStub = `
const els = {};
function el(id) {
  const o = { id, style: {}, dataset: {}, value: '', innerHTML: '', textContent: '', checked: false, disabled: false,
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } } };
  return new Proxy(o, { get: (x, k) => k in x ? x[k] : k === 'closest' || k === 'querySelector' ? s => get(id + ' ' + s)
    : k === 'querySelectorAll' ? () => [] : () => undefined });
}
function get(id) { return els[id] || (els[id] = el(id)); }
globalThis.document = { hidden: false, documentElement: el('html'), body: el('body'), getElementById: get, querySelector: get,
  querySelectorAll: () => [], addEventListener() {}, createElement: () => el('new') };
globalThis.window = { addEventListener() {}, getSelection: () => ({ type: 'None', removeAllRanges() {} }), scrollTo() {},
  matchMedia: () => ({ matches: false, addEventListener() {} }) };
Object.defineProperty(globalThis, 'navigator', { value: { language: 'en' }, configurable: true });
globalThis.localStorage = globalThis.sessionStorage = { getItem: () => null, setItem() {}, removeItem() {} };
globalThis.location = { hash: '', href: '' };
const replies = {};
globalThis.fetch = async (url, opts) => {
  const key = opts && opts.method && opts.method !== 'GET' ? opts.method + ' ' + url : url;
  return key in replies
  ? { ok: true, status: 200, json: async () => replies[key] }
  : { ok: false, status: 500, json: async () => { throw new Error('not JSON'); } };
};
const said = id => get(id).innerHTML.replace(/<[^>]*>/g, '');
`

// pageScenario runs in the page's own scope and prints what the page did.
const pageScenario = `
(async () => {
  const lists = ['conflicts', 'dhcp', 'dhcpv6', 'hsrp', 'vrrp', 'lldp', 'cdp', 'security/arp', 'security/dns', 'security/ndp'];
  lists.forEach(l => { replies['/api/' + l] = null; });
  replies['/api/status'] = { status: 'done', ipMode: 'both', subnets: [] };
  replies['/api/version'] = { version: 'test' };
  const host = (ip, subnet) => ({ ip, subnet, mac: '02:00:00:00:00:01', vendor: '' });
  const hosts = [host('192.0.2.1', 'a4'), host('198.51.100.1', 'b4'), host('2001:db8::1', 'a6'), host('2001:db8:1::1', 'b6')];
  const out = {}, files = [];
  downloadText = name => files.push(name.replace(/.*\./, ''));
  const on = () => [...enabledSubnets.hosts].sort().join();
  const poll = async (h, mode) => { if (h === 'fail') delete replies['/api/hosts']; else replies['/api/hosts'] = h; displayMode = mode || displayMode; await pollData(); };
  const file = { name: 'x.json', text: async () => JSON.stringify({ format: EXPORT_FORMAT, hosts, conflicts: [] }) };
  const csv = async list => { get('csvList').value = list; await exportCSV(); return said('csvMsg'); };
  const tryAll = async () => {
    files.length = 0;
    await exportJSON();
    await compareWithFile(file);
    const hostsMsg = await csv('hosts');
    return [files.join(), compareResult ? compareResult.diff.removed.length : -1, hostsMsg].join('|');
  };

  await new Promise(r => setTimeout(r)); // the page asks for the session and shows the login form
  loggedIn = true;
  await poll(hosts);
  toggleSubnetFilter('hosts', 'b4', false);
  await poll('fail');
  out.whileFailing = rawHosts.length + ' ' + on();
  out.exportsFailing = await tryAll();
  out.csvFetchedFailing = (delete replies['/api/dhcp'], await csv('dhcp'));
  replies['/api/dhcp'] = null;
  await poll(hosts);
  out.afterFailure = on();
  out.exports = await tryAll();
  await poll(hosts, 'ipv6');
  toggleAllSubnets('hosts', false);
  toggleSubnetFilter('hosts', 'a6', true);
  await poll(hosts, 'ipv4');
  out.backToIPv4 = on();
  await poll(hosts, 'ipv6');
  out.backToIPv6 = on();
  await poll(null, 'ipv4');
  out.empty = String(rawHosts.length);
  out.exportsEmpty = await tryAll();
  await poll(hosts);
  out.afterEmpty = on();
  loggedIn = false;
  await poll('fail');
  out.loggedOut = String(rawHosts.length);
  console.log(JSON.stringify(out));
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
`

// pageWriteScenario presses the buttons whose request the server refuses.
const pageWriteScenario = `
(async () => {
  await new Promise(r => setTimeout(r)); // the page asks for the session and shows the login form
  const out = {}, rule = { id: 'x', smtpTo: 'b@example.com' };
  loggedIn = true;
  await startScan(); out.start = said('scanMsg');
  replies['POST /api/scan/start'] = { error: 'scan is already running' };
  await startScan(); out.startTwice = said('scanMsg');
  replies['POST /api/scan/start'] = { status: 'started' };
  await startScan(); out.startGood = said('scanMsg');
  await stopScan(); out.stop = said('scanMsg');
  await editAlert('x').catch(() => {}); out.edit = said('alertMsg') + ' ' + editingAlertId;
  replies['/api/alerts'] = [rule];
  await editAlert('x'); out.editGood = said('alertMsg') + ' ' + editingAlertId;
  get('alertMsg').innerHTML = '';
  await deleteAlert('x'); out.remove = said('alertMsg');
  getAlertFormData = () => ({});
  get('alertMsg').innerHTML = '';
  await saveAlert(); out.save = said('alertMsg');
  replies['PUT /api/alerts'] = { status: 'ok' };
  get('alertMsg').innerHTML = '';
  await saveAlert(); out.saveGood = said('alertMsg');
  await logout(); out.logout = said('loginMsg') + ' ' + loggedIn;
  console.log(JSON.stringify(out));
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
`

// pageGroupScenario changes the language with the group of hosts without a
// subnet folded, then off.
const pageGroupScenario = `
(async () => {
  await new Promise(r => setTimeout(r)); // the page asks for the session and shows the login form
  const out = {};
  loggedIn = true;
  const host = (ip, subnet) => ({ ip, subnet, mac: '02:00:00:00:00:01', vendor: '' });
  replies['/api/hosts'] = [host('192.0.2.1', '192.0.2.0/24'), host('203.0.113.1', '')];
  await pollData();
  const seen = () => said('#hosts-table tbody').replace(/\s+/g, ' ');
  out.group = String(seen().includes('(Other)') && seen().includes('203.0.113.1'));
  collapsed.hosts.clear();
  toggleSubnet('hosts', subnetsShown()[0]);
  setLanguage('ko'); await pollData();
  out.folded = String(seen().includes('(기타)') && !seen().includes('203.0.113.1'));
  toggleSubnetFilter('hosts', subnetsShown()[0], false);
  setLanguage('ja'); await pollData();
  out.off = String(!seen().includes('(その他)') && seen().includes('192.0.2.1'));
  out.offCSV = shownRows('hosts-table', 'hosts', rawHosts, h => h.ip).map(h => h.ip).join();
  scannerSubnets = [];
  out.alertSubnets = getAlertSubnets().join();
  console.log(JSON.stringify(out));
  process.exit(0);
  function subnetsShown() { return groupBySubnet(rawHosts).order; }
})().catch(e => { console.error(e); process.exit(1); });
`

// pageSubnetScenario has the scanned subnets change under the form of an
// alert rule.
const pageSubnetScenario = `
(async () => {
  await new Promise(r => setTimeout(r)); // the page asks for the session and shows the login form
  const out = {};
  loggedIn = true;
  // The boxes the page last wrote, as elements.
  const lists = {};
  const boxes = ver => {
    const html = get('alertSubnetList' + ver).innerHTML;
    if (!lists[ver] || lists[ver].html !== html) {
      lists[ver] = { html, cbs: [...html.matchAll(/class="alert-subnet-cb-v\d" value="([^"]*)"( checked)?/g)].map(m => ({ value: m[1], checked: !!m[2] })) };
      get('alertSubnetAll' + ver).checked = /id="alertSubnetAllV\d" checked/.test(html);
      get('alertSubnetAll' + ver).indeterminate = false;
    }
    return lists[ver].cbs;
  };
  document.querySelectorAll = sel => {
    const m = sel.match(/^\.alert-subnet-cb-(v\d)(:checked)?$/);
    return m ? boxes(m[1].toUpperCase()).filter(cb => !m[2] || cb.checked) : [];
  };
  const populate = populateAlertSubnets;
  populateAlertSubnets = (a, b) => { populate(a, b); boxes('V4'); boxes('V6'); updateAlertSubnetAllFor('v4'); };
  const scan = async (...subnets) => { replies['/api/status'] = { status: 'done', subnets }; await pollData(); };
  const form = () => boxes('V4').map(cb => (cb.checked ? '+' : '-') + cb.value.split('.')[0]).join(' ');
  const saved = () => JSON.stringify(getAlertFormData().subnetsV4);
  for (const f of ['alertSmtpFrom', 'alertSmtpTo', 'alertSmtpHost']) get(f).value = 'x';
  get('alertEventAllV4').checked = get('alertEventAllV6').checked = true;

  await scan('192.0.2.0/24', '198.51.100.0/24');
  populateAlertSubnets(null, null);
  await scan('192.0.2.0/24', '203.0.113.0/24');
  out.all = form() + ' ' + saved();
  // A rule for two subnets, one of them gone.
  populateAlertSubnets(['192.0.2.0/24', '198.51.100.0/24'], null);
  out.gone = form() + ' ' + saved();
  // Only its own are left on the list, then another turns up.
  await scan('192.0.2.0/24');
  out.onlyNamed = form() + ' ' + saved();
  await scan('192.0.2.0/24', '203.0.113.0/24');
  out.another = form();
  boxes('V4').forEach(cb => { cb.checked = false; });
  get('alertSubnetAllV4').checked = false;
  await scan('192.0.2.0/24');
  out.none = form() + ' ' + saved();
  toggleAlertSubnetsAllFor('v4', true);
  boxes('V4').forEach(cb => { cb.checked = true; });
  out.askedAll = saved();
  await scan();
  out.empty = String(scannerSubnets.length);
  console.log(JSON.stringify(out));
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
`

// runPage runs scenario in the scope of the page's script and compares what
// it printed with want.
func runPage(t *testing.T, scenario string, want map[string]string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	page, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	_, script, ok := strings.Cut(string(page), "<script>")
	script, _, ok2 := strings.Cut(script, "</script>")
	if !ok || !ok2 {
		t.Fatal("no script in the page")
	}
	cmd := exec.Command(node, "-")
	cmd.Stdin = strings.NewReader(pageStub + script + scenario)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, stderr.String())
	}
	var got map[string]string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v in %q", err, raw)
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %q, want %q", k, got[k], w)
		}
	}
}

// A call that fails is not an empty list: the page keeps the hosts and the
// subnet choices it had, and exports and compares nothing. A list that is
// really empty is still taken as one.
func TestPageTellsFailureFromEmptyList(t *testing.T) {
	runPage(t, pageScenario, map[string]string{
		"whileFailing":      "2 a4",
		"exportsFailing":    "|-1|Request failed: /api/hosts",
		"csvFetchedFailing": "Request failed: /api/dhcp",
		"afterFailure":      "a4",
		"exports":           "json,csv|0|",
		"backToIPv4":        "a4",
		"backToIPv6":        "a6",
		"empty":             "0",
		"exportsEmpty":      "json|4|This list is empty.",
		"afterEmpty":        "a4,b4",
		"loggedOut":         "0",
	})
}

// A refused change is said on the page, never taken as done.
func TestPageSaysRefusedChanges(t *testing.T) {
	runPage(t, pageWriteScenario, map[string]string{
		"start":      "Request failed: 500",
		"startTwice": "Request failed: scan is already running",
		"startGood":  "",
		"stop":       "Request failed: 500",
		"edit":       "Request failed: /api/alerts null",
		"editGood":   " x",
		"remove":     "Request failed: 500",
		"save":       "Request failed: 500",
		"saveGood":   "Alert updated",
		"logout":     "Request failed: 500 false",
	})
}

// The group of hosts without a subnet stays off or folded over a change of
// the language, and is not offered as a subnet to alert on.
func TestPageKeepsGroupWithoutSubnetOverLanguages(t *testing.T) {
	runPage(t, pageGroupScenario, map[string]string{
		"group":        "true",
		"folded":       "true",
		"off":          "true",
		"offCSV":       "192.0.2.1",
		"alertSubnets": "192.0.2.0/24",
	})
}

// The form of an alert rule follows the subnets scanned now, keeps what is
// ticked, and never drops from a rule, or turns into all of them, the subnets
// it names that are not scanned at the moment.
func TestPageRuleFormFollowsSubnets(t *testing.T) {
	runPage(t, pageSubnetScenario, map[string]string{
		"all":       "+192 +203 []",
		"gone":      `+192 -203 +198 ["192.0.2.0/24","198.51.100.0/24"]`,
		"onlyNamed": `+192 +198 ["192.0.2.0/24","198.51.100.0/24"]`,
		"another":   "+192 -203 +198",
		"none":      `-192 ["none"]`,
		"askedAll":  "[]",
		"empty":     "0",
	})
}
