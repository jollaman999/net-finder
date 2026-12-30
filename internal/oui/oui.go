package oui

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"net-finder/internal/logx"
)

type OUIDatabase struct {
	Vendors map[string]string
	// custom holds the 3-byte prefixes custom-oui.conf names; they win over
	// the blocks of the prefix. shared holds the prefixes the IEEE has split
	// into blocks of several companies.
	custom   map[string]bool
	shared   map[string]bool
	prefix2  map[[2]byte]string
	apiCache map[string]string
	apiMu    sync.Mutex
	// apiJobs holds the online lookups queued or running, by prefix, and
	// apiQueue the prefixes the background worker has yet to look up,
	// oldest first. apiWorker is whether that worker runs. All are guarded
	// by apiMu.
	apiJobs   map[string]*apiJob
	apiQueue  []string
	apiWorker bool
	// next is the database Refresh made of this one. The online lookups
	// still running here give it their answers too. Guarded by apiMu.
	next *OUIDatabase
	// lists holds when each vendor list in the database was downloaded, in
	// the order of loadLists; zero for one there was none of. old is
	// whether one of them is due to be downloaded again.
	lists []time.Time
	old   bool
}

// apiJob is one online lookup of a prefix, and what to call with its answer.
type apiJob struct {
	oui     [3]byte
	started bool
	done    []func(string)
}

// maxAPIQueued bounds the prefixes waiting for a background online lookup.
// A burst of forged MACs would otherwise queue lookups without end.
const maxAPIQueued = 1024

var ouiURLs = []string{
	"https://standards-oui.ieee.org/oui/oui.txt",
	"https://linuxnet.ca/ieee/oui.txt",
	"https://www.wireshark.org/download/automated/data/manuf",
}

var extendedOUIURLs = []struct {
	name  string
	url   string
	cache string
}{
	{"MA-M(28bit)", "https://standards-oui.ieee.org/oui28/mam.txt", "mam.txt"},
	{"MA-S(36bit)", "https://standards-oui.ieee.org/oui36/oui36.txt", "oui36.txt"},
}

const ouiMaxAge = 7 * 24 * time.Hour

// ouiRetryDelay is how long an old list is used on after its download failed,
// before the download is tried again. ouiNoListRetryDelay is the same for a
// list there is no copy of: a first start without internet should not stay
// without vendors for hours.
const (
	ouiRetryDelay       = 6 * time.Hour
	ouiNoListRetryDelay = 10 * time.Minute
)

// ouiList is a vendor list and when it was downloaded.
type ouiList struct {
	data []byte
	at   time.Time
}

// ouiFailedAt holds when the download of a list last failed, and ouiUnsaved
// the downloaded lists that could not be saved, both by cache path and
// guarded by ouiListMu.
var (
	ouiNow      = time.Now
	ouiListMu   sync.Mutex
	ouiFailedAt = map[string]time.Time{}
	ouiUnsaved  = map[string]ouiList{}
)

// refreshDue reports whether the list cached at path may be downloaded, that
// is no failed download of it is being waited out. have is whether there is
// an old copy to use until then.
func refreshDue(path string, have bool) bool {
	delay := ouiNoListRetryDelay
	if have {
		delay = ouiRetryDelay
	}
	ouiListMu.Lock()
	defer ouiListMu.Unlock()
	failed, ok := ouiFailedAt[path]
	return !ok || ouiNow().Sub(failed) >= delay
}

// refreshFailed records that the download of the list cached at path failed.
func refreshFailed(path string) {
	ouiListMu.Lock()
	ouiFailedAt[path] = ouiNow()
	ouiListMu.Unlock()
}

// refreshDone forgets a failed download for the cache at path.
func refreshDone(path string) {
	ouiListMu.Lock()
	delete(ouiFailedAt, path)
	ouiListMu.Unlock()
}

// keepUnsaved keeps list, which could not be saved at path, in memory unless
// a newer one is there.
func keepUnsaved(path string, list ouiList) {
	ouiListMu.Lock()
	defer ouiListMu.Unlock()
	if old, ok := ouiUnsaved[path]; !ok || list.at.After(old.at) {
		ouiUnsaved[path] = list
	}
}

// dropUnsaved drops the list kept in memory for path unless it is newer than
// saved, the time of the one in the file.
func dropUnsaved(path string, saved time.Time) {
	ouiListMu.Lock()
	defer ouiListMu.Unlock()
	if old, ok := ouiUnsaved[path]; ok && !old.at.After(saved) {
		delete(ouiUnsaved, path)
	}
}

// cachedList returns the newer of the list saved at path and the one kept in
// memory for it. unsaved is whether it is the latter, have whether there is
// any.
func cachedList(path string) (list ouiList, unsaved, have bool) {
	if info, err := os.Stat(path); err == nil {
		if data, err := os.ReadFile(path); err == nil {
			list, have = ouiList{data, info.ModTime()}, true
		}
	}
	ouiListMu.Lock()
	kept, ok := ouiUnsaved[path]
	ouiListMu.Unlock()
	if ok && (!have || kept.at.After(list.at)) {
		return kept, true, true
	}
	if ok {
		dropUnsaved(path, list.at)
	}
	return list, false, have
}

// loadList returns the vendor list cached at path. One that is missing is
// downloaded. One older than ouiMaxAge is too when refresh is set; an old
// copy beats none, so it is used when the download fails or has to wait.
// Without refresh it is returned at once, and old tells it is due to be
// downloaded.
func loadList(path string, refresh bool, download func() ([]byte, error)) (list ouiList, old bool, err error) {
	list, unsaved, have := cachedList(path)
	if have && ouiNow().Sub(list.at) < ouiMaxAge {
		if unsaved {
			saveList(path, list)
		}
		return list, false, nil
	}
	if !refreshDue(path, have) {
		if have {
			return list, false, nil
		}
		return ouiList{}, false, fmt.Errorf("no vendor list: its download failed less than %v ago", ouiNoListRetryDelay)
	}
	if have && !refresh {
		return list, true, nil
	}

	data, err := download()
	if err != nil {
		refreshFailed(path)
		// Another scan may have got one meanwhile.
		if list, _, have := cachedList(path); have {
			return list, false, nil
		}
		return ouiList{}, false, err
	}
	refreshDone(path)
	list = ouiList{data, ouiNow()}
	saveList(path, list)
	return list, false, nil
}

// saveList saves list at path, or keeps it in memory when that fails, so the
// next scan does not download it again.
func saveList(path string, list ouiList) {
	if err := writeCache(path, list); err != nil {
		logx.Warnf("Could not save the vendor list %s: %v", filepath.Base(path), err)
		keepUnsaved(path, list)
		return
	}
	dropUnsaved(path, list.at)
}

func ouiCachePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "/tmp"
	}
	return filepath.Join(home, ".cache", "net-finder", "oui.txt")
}

func customOUIPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "/tmp"
	}
	return filepath.Join(home, ".config", "net-finder", "custom-oui.conf")
}

func apiCachePath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "/tmp"
	}
	return filepath.Join(home, ".cache", "net-finder", "api-cache.txt")
}

const defaultCustomOUI = `# ============================================================
# IP Dup Finder - Custom MAC Vendor Mappings
# ============================================================
# Edit this file to add/modify custom MAC vendor mappings.
# Changes will be applied on next program run without restart.
#
# Format: MAC_PREFIX<TAB>VENDOR_NAME
#   - 3-byte: XX:XX:XX	Vendor Name
#   - 2-byte: XX:XX	Vendor Name
#
# ---- Virtualization / Hypervisor ----
FA:16:3E	OpenStack/KVM (Neutron)
52:54:00	QEMU/KVM
FE:54:00	libvirt/KVM
BC:24:11	Proxmox VE
AC:DE:48	Private/KVM
# ---- Container ----
02:42	Docker
02:00:00	systemd-container
# ---- Cloud ----
42:01:0A	Google Cloud
`

// LoadOUI returns the vendor database. It waits for the download of a list
// there is no copy of, but not for that of an old one: NeedsRefresh tells
// there is one, and Refresh downloads it.
func LoadOUI() (*OUIDatabase, error) {
	lists, old := loadLists(false)
	db := newDatabase(lists)
	db.old = old
	return db, nil
}

// NeedsRefresh reports whether a list in the database is due to be
// downloaded again.
func (db *OUIDatabase) NeedsRefresh() bool { return db.old }

// Refresh downloads the lists that are due and returns the database made of
// them, or nil when none is newer than what db holds. db itself stays as it
// is.
func (db *OUIDatabase) Refresh() *OUIDatabase {
	lists, _ := loadLists(true)
	if slices.EqualFunc(lists, db.lists, func(l ouiList, at time.Time) bool { return l.at.Equal(at) }) {
		return nil
	}
	next := newDatabase(lists)
	db.apiMu.Lock()
	defer db.apiMu.Unlock()
	for prefix, vendor := range db.apiCache {
		if vendor != "" || next.apiCache[prefix] == "" {
			next.apiCache[prefix] = vendor
		}
	}
	db.next = next
	return next
}

// newDatabase makes a database of lists, custom-oui.conf and the vendors
// found online before.
func newDatabase(lists []ouiList) *OUIDatabase {
	db := &OUIDatabase{
		Vendors:  make(map[string]string),
		custom:   make(map[string]bool),
		shared:   make(map[string]bool),
		prefix2:  make(map[[2]byte]string),
		apiCache: make(map[string]string),
	}
	for _, l := range lists {
		db.parseIEEEData(l.data)
		db.lists = append(db.lists, l.at)
	}
	db.loadCustomConfig()
	db.loadAPICache()
	return db
}

// loadLists returns the IEEE list and the extended ones after it, each as
// loadList does and empty when there is none. old is whether one of them is
// due to be downloaded, which only happens without refresh.
func loadLists(refresh bool) (lists []ouiList, old bool) {
	load := func(path string, download func() ([]byte, error)) {
		// Without a list, go on with the others.
		l, o, _ := loadList(path, refresh, download)
		lists = append(lists, l)
		old = old || o
	}
	load(ouiCachePath(), downloadOUI)

	home, err := os.UserHomeDir()
	if err != nil {
		home = "/tmp"
	}
	cacheDir := filepath.Join(home, ".cache", "net-finder")
	client := &http.Client{Timeout: 60 * time.Second}
	for _, ext := range extendedOUIURLs {
		load(filepath.Join(cacheDir, ext.cache), func() ([]byte, error) {
			return fetchOUI(client, ext.url)
		})
	}
	return lists, old
}

// minOUIEntries is how many assignments a downloaded list has at least; the
// smallest of them, MA-M, has several thousand. An answer with fewer is no
// list: a captive portal or a proxy answers 200 with a page of its own.
const minOUIEntries = 1000

// maxOUIBytes bounds a downloaded list; the largest is about 7 MB.
const maxOUIBytes = 64 << 20

// fetchOUI downloads the vendor list at url.
func fetchOUI(client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxOUIBytes))
	if err != nil {
		return nil, err
	}
	if n := countAssignments(data); n < minOUIEntries {
		return nil, fmt.Errorf("%s: not a vendor list (%d assignments in %d bytes)", url, n, len(data))
	}
	return data, nil
}

// countAssignments counts the lines of data that assign a prefix, in the
// IEEE format or in Wireshark's. Many of MA-M and MA-S share one 3-byte
// prefix, so the prefixes would not tell how long a list is.
func countAssignments(data []byte) int {
	n := 0
	for line := range bytes.Lines(data) {
		prefix, _, tab := bytes.Cut(line, []byte("\t"))
		if bytes.Contains(line, []byte("(hex)")) || (tab && len(prefix) >= 8 && prefix[2] == ':' && prefix[5] == ':') {
			n++
		}
	}
	return n
}

// writeCache puts list at path in one step, so a full disk or a crash leaves
// the old copy whole. The file is dated when the list was downloaded.
func writeCache(path string, list ouiList) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(list.data)
	if err == nil {
		err = f.Chmod(0644)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chtimes(f.Name(), list.at, list.at)
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func downloadOUI() ([]byte, error) {
	client := &http.Client{Timeout: 60 * time.Second}

	var lastErr error
	for _, url := range ouiURLs {
		data, err := fetchOUI(client, url)
		if err == nil {
			return data, nil
		}
		lastErr = err
	}

	return nil, fmt.Errorf("all sources failed: %v", lastErr)
}

// blockKey returns the Vendors key of a block of the 3-byte prefix, given
// the line of an IEEE list that names its range ("700000-7FFFFF (base 16)"):
// the prefix and one digit for MA-M, three for MA-S. It returns "" for any
// other line; the one in the MA-L list has no range.
func blockKey(prefix, line string) string {
	rng, _, ok := strings.Cut(line, "(base 16)")
	first, last, isRange := strings.Cut(strings.ToUpper(strings.TrimSpace(rng)), "-")
	if !ok || !isRange || len(first) != 6 || len(last) != 6 {
		return ""
	}
	switch {
	case first[1:] == "00000" && last == first[:1]+"FFFFF":
		return prefix + ":" + first[:1]
	case first[3:] == "000" && last == first[:3]+"FFF":
		return prefix + ":" + first[:2] + ":" + first[2:3]
	}
	return ""
}

// markShared records that the IEEE has split the 3-byte prefix into blocks
// of several companies.
func (db *OUIDatabase) markShared(prefix string) {
	if db.shared == nil {
		db.shared = make(map[string]bool)
	}
	db.shared[prefix] = true
}

func (db *OUIDatabase) parseIEEEData(data []byte) error {
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	// The prefix and vendor of the last "(hex)" line. Whether they are for
	// the whole prefix or one block of it is told by the line after it.
	var hexPrefix, hexVendor string
	flush := func() {
		if hexVendor != "" {
			db.Vendors[hexPrefix] = hexVendor
		}
		hexVendor = ""
	}
	defer flush()
	for scanner.Scan() {
		line := scanner.Text()

		if hexVendor != "" {
			if key := blockKey(hexPrefix, line); key != "" {
				db.Vendors[key] = hexVendor
				db.markShared(hexPrefix)
				hexVendor = ""
				continue
			}
			flush()
		}

		if strings.Contains(line, "(hex)") {
			parts := strings.SplitN(line, "(hex)", 2)
			if len(parts) != 2 {
				continue
			}
			prefix := strings.TrimSpace(parts[0])
			prefix = strings.ReplaceAll(prefix, "-", ":")
			prefix = strings.ToUpper(prefix)
			hexPrefix, hexVendor = prefix, strings.TrimSpace(parts[1])
			continue
		}

		if len(line) == 0 || line[0] == '#' {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			continue
		}
		prefix := strings.TrimSpace(fields[0])

		vendor := ""
		if len(fields) >= 3 && strings.TrimSpace(fields[2]) != "" {
			vendor = strings.TrimSpace(fields[2])
		} else {
			vendor = strings.TrimSpace(fields[1])
		}
		if vendor == "" {
			continue
		}

		if strings.Contains(prefix, "/") {
			slashParts := strings.SplitN(prefix, "/", 2)
			macBytes, err := net.ParseMAC(slashParts[0])
			if err != nil || len(macBytes) < 4 {
				continue
			}
			var key string
			switch slashParts[1] {
			case "28":
				key = fmt.Sprintf("%02X:%02X:%02X:%X", macBytes[0], macBytes[1], macBytes[2], macBytes[3]>>4)
			case "36":
				if len(macBytes) >= 5 {
					key = fmt.Sprintf("%02X:%02X:%02X:%02X:%X", macBytes[0], macBytes[1], macBytes[2], macBytes[3], macBytes[4]>>4)
				}
			default:
				continue
			}
			if key != "" {
				db.Vendors[key] = vendor
				db.markShared(key[:8])
			}
			continue
		}

		if len(prefix) != 8 {
			continue
		}
		prefix = strings.ReplaceAll(prefix, "-", ":")
		prefix = strings.ToUpper(prefix)
		if _, exists := db.Vendors[prefix]; !exists {
			db.Vendors[prefix] = vendor
		}
	}

	return scanner.Err()
}

func (db *OUIDatabase) loadCustomConfig() {
	path := customOUIPath()

	if _, err := os.Stat(path); os.IsNotExist(err) {
		dir := filepath.Dir(path)
		if mkErr := os.MkdirAll(dir, 0755); mkErr == nil {
			os.WriteFile(path, []byte(defaultCustomOUI), 0644)
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' {
			continue
		}

		fields := strings.SplitN(line, "\t", 2)
		if len(fields) != 2 {
			continue
		}

		prefix := strings.TrimSpace(fields[0])
		prefix = strings.ReplaceAll(prefix, "-", ":")
		prefix = strings.ToUpper(prefix)
		vendor := strings.TrimSpace(fields[1])

		if vendor == "" {
			continue
		}

		switch len(prefix) {
		case 8:
			db.Vendors[prefix] = vendor
			db.custom[prefix] = true
		case 5:
			var key [2]byte
			_, err := fmt.Sscanf(prefix, "%02X:%02X", &key[0], &key[1])
			if err == nil {
				db.prefix2[key] = vendor
			}
		}
	}

}

func (db *OUIDatabase) loadAPICache() {
	data, err := os.ReadFile(apiCachePath())
	if err != nil {
		return
	}
	parseAPICache(data, db.apiCache)
}

// parseAPICache adds the prefixes and vendors listed in data, the contents
// of api-cache.txt, to m.
func parseAPICache(data []byte, m map[string]string) {
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		fields := strings.SplitN(line, "\t", 2)
		if len(fields) == 2 {
			m[strings.ToUpper(fields[0])] = fields[1]
		}
	}
}

// apiCacheFileMu serializes the saves of api-cache.txt. Each scan loads an
// OUIDatabase of its own, and one replaced by a newer scan still finishes
// the lookups queued on it, so several may save at once.
var apiCacheFileMu sync.Mutex

// saveAPICache adds the vendors db found online to api-cache.txt. What the
// file holds already, saved by another OUIDatabase, is kept; db's own answer
// wins for a prefix both have. The file is replaced whole by a rename, so a
// reader never sees it half written.
func (db *OUIDatabase) saveAPICache() {
	db.apiMu.Lock()
	found := make(map[string]string, len(db.apiCache))
	for prefix, vendor := range db.apiCache {
		// A miss is remembered for this run only; persisting it would turn
		// one failed request (network down, rate limit) into "Unknown" for
		// good.
		if vendor != "" {
			found[prefix] = vendor
		}
	}
	db.apiMu.Unlock()
	if len(found) == 0 {
		return
	}

	apiCacheFileMu.Lock()
	defer apiCacheFileMu.Unlock()

	path := apiCachePath()
	dir := filepath.Dir(path)
	os.MkdirAll(dir, 0755)

	merged := make(map[string]string)
	if data, err := os.ReadFile(path); err == nil {
		parseAPICache(data, merged)
	}
	for prefix, vendor := range found {
		merged[prefix] = vendor
	}

	var sb strings.Builder
	sb.WriteString("# Auto-generated MAC Vendor API cache\n")
	for prefix, vendor := range merged {
		sb.WriteString(prefix)
		sb.WriteString("\t")
		sb.WriteString(vendor)
		sb.WriteString("\n")
	}

	tmp, err := os.CreateTemp(dir, ".api-cache-*.tmp")
	if err != nil {
		return
	}
	_, werr := tmp.WriteString(sb.String())
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Chmod(tmp.Name(), 0644) != nil || os.Rename(tmp.Name(), path) != nil {
		os.Remove(tmp.Name())
	}
}

// apiLookupMAC looks up the vendor of mac's prefix online and returns it, or
// "" when no API knows it. A prefix asked before is answered from the cache.
// While a lookup of the prefix runs, it waits for that one rather than
// asking again; one only queued is run here at once.
func (db *OUIDatabase) apiLookupMAC(mac net.HardwareAddr) string {
	prefix := fmt.Sprintf("%02X:%02X:%02X", mac[0], mac[1], mac[2])

	db.apiMu.Lock()
	if v, ok := db.apiCache[prefix]; ok {
		db.apiMu.Unlock()
		return v
	}
	if db.apiJobs == nil {
		db.apiJobs = make(map[string]*apiJob)
	}
	j := db.apiJobs[prefix]
	if j != nil && j.started {
		ch := make(chan string, 1)
		j.done = append(j.done, func(v string) { ch <- v })
		db.apiMu.Unlock()
		return <-ch
	}
	if j == nil {
		j = &apiJob{oui: [3]byte{mac[0], mac[1], mac[2]}}
		db.apiJobs[prefix] = j
	}
	j.started = true
	db.apiMu.Unlock()

	v := db.askAPIs(j.oui)
	db.finishAPIJob(prefix, v)
	return v
}

// askAPIs asks the online APIs for the vendor of the prefix oui and caches
// the answer, "" when none knows it.
func (db *OUIDatabase) askAPIs(oui [3]byte) string {
	prefix := fmt.Sprintf("%02X:%02X:%02X", oui[0], oui[1], oui[2])
	query := fmt.Sprintf("%02x-%02x-%02x", oui[0], oui[1], oui[2])
	urls := []string{
		"https://api.macvendors.com/" + query,
		"https://api.maclookup.app/v2/macs/" + query + "/company/name",
	}

	client := &http.Client{Timeout: 5 * time.Second}

	for _, url := range urls {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "net-finder/1.0")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		// A vendor name is a short line of text. Read a bounded amount and
		// reject anything else: a filtering proxy that answers 200 with its
		// block page would otherwise have its HTML stored as the vendor.
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxVendorLen+1))
		resp.Body.Close()

		if err == nil && resp.StatusCode == http.StatusOK {
			vendor := strings.TrimSpace(string(body))
			if plausibleVendor(vendor) && vendor != "N/A" && vendor != "*NO COMPANY*" && !strings.Contains(vendor, "not found") {
				db.apiMu.Lock()
				db.setAPICacheLocked(prefix, vendor)
				db.apiMu.Unlock()
				db.saveAPICache()
				return vendor
			}
		}
	}

	db.apiMu.Lock()
	db.setAPICacheLocked(prefix, "")
	db.apiMu.Unlock()

	return ""
}

func (db *OUIDatabase) setAPICacheLocked(prefix, vendor string) {
	if db.apiCache == nil {
		db.apiCache = make(map[string]string)
	}
	db.apiCache[prefix] = vendor
	if db.next != nil {
		db.next.apiMu.Lock()
		db.next.setAPICacheLocked(prefix, vendor)
		db.next.apiMu.Unlock()
	}
}

// finishAPIJob ends the lookup of prefix, which found the vendor v ("" for
// none), and hands v to each one waiting for it on a goroutine of its own: a
// caller may hold a lock while it looks a vendor up, and another one waiting
// may need that lock to take the answer.
func (db *OUIDatabase) finishAPIJob(prefix string, v string) {
	db.apiMu.Lock()
	j := db.apiJobs[prefix]
	delete(db.apiJobs, prefix)
	db.apiMu.Unlock()
	if j == nil {
		return
	}
	for _, done := range j.done {
		go done(v)
	}
}

// LookupOnline starts in the background the online lookup Lookup would make
// for mac, and returns at once. done is called, on another goroutine, with
// what Lookup returns once it is over. One lookup runs per prefix: a call
// while one is queued or running for the prefix of mac waits for that one.
// The lookups queued here run one at a time. It returns false, and done is
// not called, when too many wait already; a later call asks again.
func (db *OUIDatabase) LookupOnline(mac net.HardwareAddr, done func(vendor string)) bool {
	if v, final := db.LookupCached(mac); final {
		go done(v)
		return true
	}
	answer := func(v string) {
		if v == "" {
			v = "Unknown"
		}
		done(v)
	}
	prefix := fmt.Sprintf("%02X:%02X:%02X", mac[0], mac[1], mac[2])
	db.apiMu.Lock()
	defer db.apiMu.Unlock()
	if v, ok := db.apiCache[prefix]; ok {
		go answer(v)
		return true
	}
	if j := db.apiJobs[prefix]; j != nil {
		j.done = append(j.done, answer)
		return true
	}
	if len(db.apiQueue) >= maxAPIQueued {
		return false
	}
	if db.apiJobs == nil {
		db.apiJobs = make(map[string]*apiJob)
	}
	db.apiJobs[prefix] = &apiJob{oui: [3]byte{mac[0], mac[1], mac[2]}, done: []func(string){answer}}
	db.apiQueue = append(db.apiQueue, prefix)
	if !db.apiWorker {
		db.apiWorker = true
		go db.runAPIQueue()
	}
	return true
}

// runAPIQueue looks up the queued prefixes one at a time until none is
// left. A prefix apiLookupMAC took over is skipped.
func (db *OUIDatabase) runAPIQueue() {
	for {
		db.apiMu.Lock()
		var prefix string
		var j *apiJob
		for len(db.apiQueue) > 0 && j == nil {
			prefix = db.apiQueue[0]
			db.apiQueue = db.apiQueue[1:]
			if x := db.apiJobs[prefix]; x != nil && !x.started {
				x.started = true
				j = x
			}
		}
		if j == nil {
			db.apiQueue = nil
			db.apiWorker = false
			db.apiMu.Unlock()
			return
		}
		db.apiMu.Unlock()
		db.finishAPIJob(prefix, db.askAPIs(j.oui))
	}
}

// maxVendorLen bounds an online lookup's answer; real names are well under it.
const maxVendorLen = 256

func plausibleVendor(v string) bool {
	if v == "" || len(v) > maxVendorLen || strings.ContainsAny(v, "<>{}\n\r") {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			return false
		}
	}
	return true
}

func isLocallyAdministered(mac net.HardwareAddr) bool {
	return len(mac) > 0 && mac[0]&0x02 != 0
}

func (db *OUIDatabase) Lookup(mac net.HardwareAddr) string {
	if v, final := db.LookupCached(mac); final {
		return v
	}
	if vendor := db.apiLookupMAC(mac); vendor != "" {
		return vendor
	}
	return "Unknown"
}

// LookupCached returns the vendor of mac from what is known without asking
// online: the tables and the answers of earlier online lookups. final is
// false when only an online lookup could tell and none has answered yet;
// vendor is then "Unknown". LookupOnline makes that lookup.
func (db *OUIDatabase) LookupCached(mac net.HardwareAddr) (vendor string, final bool) {
	if len(mac) < 3 {
		return "Unknown", true
	}

	prefix := fmt.Sprintf("%02X:%02X:%02X", mac[0], mac[1], mac[2])
	if db.custom[prefix] {
		return db.Vendors[prefix], true
	}

	// 36-bit MA-S (most specific)
	if len(mac) >= 5 {
		key36 := fmt.Sprintf("%02X:%02X:%02X:%02X:%X", mac[0], mac[1], mac[2], mac[3], mac[4]>>4)
		if vendor, ok := db.Vendors[key36]; ok {
			return vendor, true
		}
	}

	// 28-bit MA-M
	if len(mac) >= 4 {
		key28 := fmt.Sprintf("%02X:%02X:%02X:%X", mac[0], mac[1], mac[2], mac[3]>>4)
		if vendor, ok := db.Vendors[key28]; ok {
			return vendor, true
		}
	}

	// 24-bit OUI
	if vendor, ok := db.Vendors[prefix]; ok {
		if vendor != "IEEE Registration Authority" {
			return vendor, true
		}
	}

	// 2-byte prefix (Docker etc.)
	key2 := [2]byte{mac[0], mac[1]}
	if vendor, ok := db.prefix2[key2]; ok {
		return vendor, true
	}

	// In a block of a shared prefix that no list names. The online lookup
	// asks by the prefix alone, so its answer could be any of the companies.
	if db.shared[prefix] {
		return "Unknown", true
	}

	// Check API cache
	db.apiMu.Lock()
	if vendor, ok := db.apiCache[prefix]; ok {
		db.apiMu.Unlock()
		if vendor != "" {
			return vendor, true
		}
		if isLocallyAdministered(mac) {
			return "LAA(Virtual/Local)", true
		}
		return "Unknown", true
	}
	db.apiMu.Unlock()

	// A locally administered address is not registered with the IEEE, so
	// no API knows it; asking only costs up to two 5s timeouts per random
	// MAC (phones, VMs) and tells a third party the MAC.
	if isLocallyAdministered(mac) {
		return "LAA(Virtual/Local)", true
	}
	return "Unknown", false
}

// OUIPrefixes returns all registered 24-bit OUI prefixes (globally-unique
// unicast only) as 3-byte arrays. Used to synthesize MACs that look like real
// vendor devices rather than obviously software-generated locally-administered
// addresses.
func (db *OUIDatabase) OUIPrefixes() [][3]byte {
	out := make([][3]byte, 0, len(db.Vendors))
	for key := range db.Vendors {
		// Accept only canonical 24-bit prefixes "XX:XX:XX".
		if len(key) != 8 || key[2] != ':' || key[5] != ':' {
			continue
		}
		var p [3]byte
		if _, err := fmt.Sscanf(key, "%02X:%02X:%02X", &p[0], &p[1], &p[2]); err != nil {
			continue
		}
		// Skip multicast (bit0) and locally-administered (bit1) first octets.
		if p[0]&0x03 != 0 {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (db *OUIDatabase) FormatMAC(mac net.HardwareAddr) string {
	if len(mac) < 6 {
		return mac.String()
	}
	vendor := db.Lookup(mac)
	macUpper := strings.ToUpper(mac.String())
	suffix := fmt.Sprintf("%02X:%02X:%02X", mac[3], mac[4], mac[5])
	return fmt.Sprintf("%s_%s (%s)", vendor, suffix, macUpper)
}
