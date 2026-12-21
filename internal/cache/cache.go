package cache

import (
	"container/list"
	"strconv"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const maxTTL = time.Hour

type entry struct {
	key     string
	message *dns.Msg
	expires time.Time
}

type Cache struct {
	mu       sync.Mutex
	capacity int
	items    map[string]*list.Element
	order    *list.List
	now      func() time.Time
}

func New(capacity int) *Cache {
	if capacity < 1 {
		capacity = 1
	}
	return &Cache{
		capacity: capacity,
		items:    make(map[string]*list.Element, capacity),
		order:    list.New(),
		now:      time.Now,
	}
}

func (c *Cache) Get(request *dns.Msg) (*dns.Msg, bool) {
	key, ok := cacheKey(request)
	if !ok {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	element, exists := c.items[key]
	if !exists {
		return nil, false
	}
	item := element.Value.(*entry)
	now := c.now()
	if !now.Before(item.expires) {
		c.remove(element)
		return nil, false
	}
	c.order.MoveToFront(element)
	response := item.message.Copy()
	response.Id = request.Id
	remaining := uint32(item.expires.Sub(now).Seconds())
	setTTL(response, remaining)
	return response, true
}

func (c *Cache) Set(request, response *dns.Msg) bool {
	key, ok := cacheKey(request)
	if !ok || response == nil || response.Truncated ||
		(response.Rcode != dns.RcodeSuccess && response.Rcode != dns.RcodeNameError) {
		return false
	}
	ttl, found := responseTTL(response)
	if !found || ttl == 0 {
		return false
	}
	if ttl > uint32(maxTTL.Seconds()) {
		ttl = uint32(maxTTL.Seconds())
	}
	stored := response.Copy()
	stored.Id = 0
	c.mu.Lock()
	defer c.mu.Unlock()
	if existing, exists := c.items[key]; exists {
		c.order.Remove(existing)
		delete(c.items, key)
	}
	element := c.order.PushFront(&entry{
		key: key, message: stored,
		expires: c.now().Add(time.Duration(ttl) * time.Second),
	})
	c.items[key] = element
	for c.order.Len() > c.capacity {
		c.remove(c.order.Back())
	}
	return true
}

func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

func (c *Cache) remove(element *list.Element) {
	if element == nil {
		return
	}
	item := element.Value.(*entry)
	delete(c.items, item.key)
	c.order.Remove(element)
}

func cacheKey(message *dns.Msg) (string, bool) {
	if message == nil || len(message.Question) != 1 || message.Opcode != dns.OpcodeQuery {
		return "", false
	}
	question := message.Question[0]
	if question.Qclass != dns.ClassINET {
		return "", false
	}
	do := false
	udpSize := uint16(512)
	if opt := message.IsEdns0(); opt != nil {
		do = opt.Do()
		udpSize = opt.UDPSize()
	}
	if opt := message.IsEdns0(); opt != nil && len(opt.Option) > 0 {
		return "", false
	}
	return dns.CanonicalName(question.Name) + "|" +
		strconv.Itoa(int(question.Qtype)) + "|" + strconv.Itoa(int(question.Qclass)) +
		"|" + boolString(message.RecursionDesired) + "|" +
		boolString(message.CheckingDisabled) + "|" + boolString(message.AuthenticatedData) +
		"|" + boolString(do) + "|" + strconv.Itoa(int(udpSize)), true
}

func responseTTL(message *dns.Msg) (uint32, bool) {
	// RFC 2308: negative answers are cacheable only when an SOA is present,
	// and their lifetime is min(SOA TTL, SOA.MINIMUM).
	if message.Rcode == dns.RcodeNameError || (message.Rcode == dns.RcodeSuccess && len(message.Answer) == 0) {
		var negativeTTL uint32
		for _, record := range message.Ns {
			soa, ok := record.(*dns.SOA)
			if !ok {
				continue
			}
			negativeTTL = soa.Hdr.Ttl
			if soa.Minttl < negativeTTL {
				negativeTTL = soa.Minttl
			}
			return negativeTTL, negativeTTL > 0
		}
		return 0, false
	}

	var minimum uint32
	found := false
	records := make([]dns.RR, 0, len(message.Answer)+len(message.Ns)+len(message.Extra))
	records = append(records, message.Answer...)
	records = append(records, message.Ns...)
	records = append(records, message.Extra...)
	for _, record := range records {
		if record == nil || record.Header().Rrtype == dns.TypeOPT {
			continue
		}
		ttl := record.Header().Ttl
		if !found || ttl < minimum {
			minimum = ttl
		}
		found = true
	}
	return minimum, found
}

func setTTL(message *dns.Msg, ttl uint32) {
	for _, section := range [][]dns.RR{message.Answer, message.Ns, message.Extra} {
		for _, record := range section {
			if record != nil && record.Header().Rrtype != dns.TypeOPT {
				record.Header().Ttl = ttl
			}
		}
	}
}

func boolString(value bool) string {
	if value {
		return "1"
	}
	return "0"
}
