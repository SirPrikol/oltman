// oltagent — лёгкий агент для GPON OLT-стика VOLT (EtherType 0x88B6).
//
// Один статический бинарник без зависимостей: стоит в L2-сегменте рядом со
// стиком и отдаёт по HTTP то, что нужно центральному oltman.
//
// Сборка:
//
//	go build -trimpath -ldflags "-s -w" -o oltagent oltagent.go
//
// Запуск:
//
//	./oltagent /etc/oltagent.json
//
// Работает только на Linux: используется AF_PACKET (сырые Ethernet-кадры).
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	ethType    = 0x88B6
	cmdRead    = 0x00
	cmdResp    = 0x01
	cmdSet     = 0x02
	cmdSetResp = 0x03
	reqDataLen = 38
)

var magic = []byte{0xB9, 0x58, 0xD6, 0x3A}

var offlineReasons = map[byte]string{
	0: "не применимо",
	1: "dying gasp (пропало питание)",
	2: "нет сигнала (LOS)",
	3: "потеря кадра (LOF)",
	4: "потеря PLOAM",
	5: "ошибка авторизации",
	6: "деактивирована",
	7: "ошибка OMCI",
	8: "ошибка ranging",
}

// ---------------------------------------------------------------- конфиг

type OltConf struct {
	Name  string `json:"name"`
	MAC   string `json:"mac"`
	Iface string `json:"iface"`
}

type Auth struct {
	User     string `json:"user"`
	Password string `json:"password"`
}

type Config struct {
	Listen     string    `json:"listen"`
	Port       int       `json:"port"`
	Timeout    float64   `json:"timeout"`
	AllowWrite bool      `json:"allow_write"`
	Auth       Auth      `json:"auth"`
	Olts       []OltConf `json:"olts"`
}

// ---------------------------------------------------------------- L2-клиент

type Olt struct {
	name    string
	oltMAC  []byte
	srcMAC  []byte
	ifindex int
	iface   string
	timeout time.Duration
	mu      sync.Mutex
	seq     uint16
}

func NewOlt(c OltConf, timeout float64) (*Olt, error) {
	dst, err := net.ParseMAC(c.MAC)
	if err != nil {
		return nil, fmt.Errorf("bad mac %q: %w", c.MAC, err)
	}
	ifi, err := net.InterfaceByName(c.Iface)
	if err != nil {
		return nil, fmt.Errorf("bad iface %q: %w", c.Iface, err)
	}
	return &Olt{
		name:    c.Name,
		oltMAC:  dst,
		srcMAC:  ifi.HardwareAddr,
		ifindex: ifi.Index,
		iface:   c.Iface,
		timeout: time.Duration(timeout * float64(time.Second)),
	}, nil
}

func (o *Olt) open() (int, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethType)))
	if err != nil {
		return -1, err
	}
	sa := &syscall.SockaddrLinklayer{Protocol: htons(ethType), Ifindex: o.ifindex}
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	tv := syscall.Timeval{Usec: 200000}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Request — одна транзакция протокола. Возвращает код ответа и данные.
func (o *Olt) Request(page, reg, idx byte, data []byte, cmd byte, retries int) (byte, []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()

	fd, err := o.open()
	if err != nil {
		log.Printf("olt %s: socket: %v", o.name, err)
		return 0, nil
	}
	defer syscall.Close(fd)

	for attempt := 0; attempt <= retries; attempt++ {
		o.seq++
		seq := o.seq
		total := 12 + len(data)
		payload := make([]byte, 12)
		copy(payload, magic)
		binary.BigEndian.PutUint16(payload[4:], seq)
		binary.BigEndian.PutUint16(payload[6:], uint16(total))
		payload[8], payload[9], payload[10], payload[11] = cmd, page, reg, idx
		payload = append(payload, data...)
		if len(payload) < 12+reqDataLen {
			payload = append(payload, make([]byte, 12+reqDataLen-len(payload))...)
		}
		frame := make([]byte, 14+len(payload))
		copy(frame[0:6], o.oltMAC)
		copy(frame[6:12], o.srcMAC)
		binary.BigEndian.PutUint16(frame[12:14], ethType)
		copy(frame[14:], payload)

		if err := syscall.Sendto(fd, frame, 0,
			&syscall.SockaddrLinklayer{Ifindex: o.ifindex, Halen: 6, Addr: addr8(o.oltMAC)}); err != nil {
			continue
		}

		deadline := time.Now().Add(o.timeout)
		buf := make([]byte, 4096)
		for time.Now().Before(deadline) {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				continue // таймаут сокета — ждём до общего deadline
			}
			if n < 26 || binary.BigEndian.Uint16(buf[12:14]) != ethType {
				continue
			}
			if !bytes.Equal(buf[6:12], o.oltMAC) {
				continue
			}
			rpl := buf[14:n]
			if len(rpl) < 12 || !bytes.Equal(rpl[:4], magic) {
				continue
			}
			if binary.BigEndian.Uint16(rpl[4:6]) != seq {
				continue
			}
			rlen := int(binary.BigEndian.Uint16(rpl[6:8]))
			end := 12 + rlen - 12
			if end < 12 {
				end = 12
			}
			if end > len(rpl) {
				end = len(rpl)
			}
			out := make([]byte, end-12)
			copy(out, rpl[12:end])
			return rpl[8], out
		}
	}
	return 0, nil
}

func addr8(m []byte) [8]uint8 {
	var a [8]uint8
	copy(a[:], m)
	return a
}

func (o *Olt) Read(page, reg byte, idxOpt ...byte) []byte {
	idx := byte(0xFF)
	if len(idxOpt) > 0 {
		idx = idxOpt[0]
	}
	cmd, data := o.Request(page, reg, idx, nil, cmdRead, 2)
	if cmd != cmdResp {
		return nil
	}
	return data
}

// ---------------------------------------------------------------- статус

type ONU struct {
	Idx       int     `json:"idx"`
	State     int     `json:"state"`
	Vendor    string  `json:"vendor"`
	ID        string  `json:"id"`
	Loid      string  `json:"loid,omitempty"`
	Offline   string  `json:"offline_reason,omitempty"`
	Distance  float64 `json:"distance_m,omitempty"`
	RxDBM     float64 `json:"rx_dbm,omitempty"`
	TxDBM     float64 `json:"tx_dbm,omitempty"`
}

type Found struct {
	MAC     string `json:"mac"`
	Version string `json:"version"`
	Serial  string `json:"serial,omitempty"`
}

type Status struct {
	Name        string  `json:"name"`
	Online      bool    `json:"online"`
	Error       string  `json:"error"`
	Version     string  `json:"version,omitempty"`
	Serial      string  `json:"serial,omitempty"`
	UptimeRaw   uint64  `json:"uptime_raw,omitempty"`
	Temperature float64 `json:"temperature,omitempty"`
	TempMax     float64 `json:"temp_max,omitempty"`
	UplinkMbps  int     `json:"uplink_mbps,omitempty"`
	MaxONU      int     `json:"max_onu,omitempty"`
	FwMajor     int     `json:"fw_major,omitempty"`
	OnuCount    int     `json:"onu_count"`
	Onus        []ONU   `json:"onus"`
	TS          float64 `json:"ts"`
	MAC         string  `json:"mac"`
	Iface       string  `json:"iface"`
}

func xadc(raw uint16) float64 {
	return math.Round((float64(raw)*503.975/4096.0-273.15)*100) / 100
}

func (o *Olt) Status() Status {
	st := Status{Name: o.name, MAC: macString(o.oltMAC), Iface: o.iface,
		TS: float64(time.Now().UnixNano()) / 1e9, Onus: []ONU{}}

	ver := o.Read(0x00, 0x00)
	if ver == nil {
		st.Error = "нет ответа"
		return st
	}
	st.Online = true
	st.Version = string(bytes.TrimRight(ver, "\x00"))

	if sn := o.Read(0x00, 0x08); sn != nil {
		st.Serial = hex.EncodeToString(sn)
	}
	if up := o.Read(0x00, 0x01); up != nil && len(up) >= 6 {
		var v uint64
		for _, b := range up[:6] {
			v = v<<8 | uint64(b)
		}
		st.UptimeRaw = v
	}
	if t := o.Read(0x00, 0x03); t != nil && len(t) >= 2 {
		st.Temperature = xadc(binary.BigEndian.Uint16(t))
	}
	if t := o.Read(0x00, 0x04); t != nil && len(t) >= 2 {
		st.TempMax = xadc(binary.BigEndian.Uint16(t))
	}
	if sp := o.Read(0x00, 0x0F); sp != nil && len(sp) >= 2 {
		st.UplinkMbps = int(binary.LittleEndian.Uint16(sp))
	}
	if mx := o.Read(0x01, 0x18); mx != nil && len(mx) >= 1 {
		st.MaxONU = int(mx[0])
	}
	if fw := o.Read(0x01, 0x19); fw != nil && len(fw) >= 1 {
		st.FwMajor = int(fw[0])
	}
	if cnt := o.Read(0x02, 0x00); cnt != nil && len(cnt) >= 1 {
		st.OnuCount = int(cnt[0])
	}

	for idx := 0; idx < 32; idx++ {
		state := o.Read(0x02, 0x01, byte(idx))
		if len(state) == 0 || state[0] == 0 {
			continue
		}
		onu := ONU{Idx: idx, State: int(state[0])}
		if info := o.Read(0x02, 0x06, byte(idx)); len(info) >= 8 {
			onu.Vendor = string(bytes.TrimRight(info[:4], "\x00"))
			onu.ID = hex.EncodeToString(info[4:8])
		}
		if _, loid := o.Request(0x02, 0x08, byte(idx), nil, cmdRead, 0); loid != nil {
			onu.Loid = string(bytes.TrimRight(bytes.SplitN(loid, []byte{0}, 2)[0], " "))
		}
		if _, off := o.Request(0x02, 0x0D, byte(idx), nil, cmdRead, 0); len(off) >= 1 {
			if name, ok := offlineReasons[off[0]]; ok {
				onu.Offline = name
			} else {
				onu.Offline = fmt.Sprintf("код %d", off[0])
			}
		}
		if d := o.Read(0x02, 0x07, byte(idx)); len(d) == 4 {
			onu.Distance = math.Round(float64(binary.BigEndian.Uint32(d))*0.001048576*100) / 100
		}
		if d := o.Read(0x02, 0x0F, byte(idx)); len(d) >= 4 {
			rx := binary.BigEndian.Uint16(d[0:2])
			tx := binary.BigEndian.Uint16(d[2:4])
			if rx != 0 {
				onu.RxDBM = math.Round(10*math.Log10(float64(rx)/512/1000)*100) / 100
			}
			if tx != 0 {
				onu.TxDBM = math.Round(10*math.Log10(float64(tx)/10000)*100) / 100
			}
		}
		st.Onus = append(st.Onus, onu)
	}
	return st
}

func macString(m []byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// ---------------------------------------------------------------- команды

func (o *Olt) Command(id int, target int, op string, data []byte) map[string]interface{} {
	page := byte((id >> 8) & 0xFF)
	reg := byte(id & 0xFF)
	cmd := byte(cmdRead)
	if op == "set" {
		cmd = cmdSet
	}
	start := time.Now()
	rcmd, rdata := o.Request(page, reg, byte(target), data, cmd, 0)
	ok := (op == "set" && rcmd == cmdSetResp) || (op != "set" && rcmd == cmdResp)
	out := map[string]interface{}{
		"ok":         ok,
		"cmd":        int(rcmd),
		"elapsed_ms": int(time.Since(start) / time.Millisecond),
		"page":       int(page),
		"reg":        int(reg),
	}
	if rdata != nil {
		out["hex"] = hex.EncodeToString(rdata)
	} else {
		out["hex"] = nil
	}
	return out
}

func (o *Olt) OnuAction(action string, idx int) (bool, string) {
	var reg byte
	switch action {
	case "deactivate":
		reg = 0x09
	case "activate":
		reg = 0x0E
	default:
		return false, "неизвестное действие"
	}
	cmd, data := o.Request(0x02, reg, byte(idx), nil, cmdSet, 0)
	if cmd != cmdSetResp {
		return false, "нет подтверждения"
	}
	return bytes.Equal(data, []byte{1}), hex.EncodeToString(data)
}

// ---------------------------------------------------------------- HTTP

type server struct {
	mu       sync.RWMutex
	conf     Config
	olts     map[string]*Olt
	confPath string
}

func (s *server) get(name string) *Olt {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if o, ok := s.olts[name]; ok {
		return o
	}
	if len(s.olts) == 1 {
		for _, o := range s.olts {
			return o
		}
	}
	return nil
}

func (s *server) list() []OltConf {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]OltConf, 0, len(s.olts))
	for _, o := range s.olts {
		out = append(out, OltConf{Name: o.name, MAC: macString(o.oltMAC), Iface: o.iface})
	}
	return out
}

func saveConf(path string, conf Config) error {
	if data, err := os.ReadFile(path); err == nil {
		bak := fmt.Sprintf("%s.bak_%s", path, time.Now().Format("20060102_150405"))
		_ = os.WriteFile(bak, data, 0o600)
	}
	out, err := json.MarshalIndent(conf, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *server) auth(r *http.Request) bool {
	u, p, ok := r.BasicAuth()
	if !ok {
		return false
	}
	user := s.conf.Auth.User
	if user == "" {
		user = "admin"
	}
	return u == user && p == s.conf.Auth.Password
}

func (s *server) deny(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="oltagent"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.auth(r) {
		s.deny(w)
		return
	}
	switch {
	case r.URL.Path == "/api/health":
		writeJSON(w, 200, map[string]interface{}{"ok": true, "ts": time.Now().Unix()})
	case r.URL.Path == "/api/status" && r.Method == http.MethodGet:
		s.mu.RLock()
		snapshot := make(map[string]*Olt, len(s.olts))
		for k, v := range s.olts {
			snapshot[k] = v
		}
		s.mu.RUnlock()
		out := map[string]Status{}
		for name, o := range snapshot {
			out[name] = o.Status()
		}
		writeJSON(w, 200, map[string]interface{}{"olts": out})
	case r.URL.Path == "/api/read" && r.Method == http.MethodGet:
		q := r.URL.Query()
		o := s.get(q.Get("olt"))
		if o == nil {
			writeJSON(w, 404, map[string]string{"error": "olt not found"})
			return
		}
		page, _ := strconv.ParseUint(q.Get("page"), 0, 8)
		reg, _ := strconv.ParseUint(q.Get("reg"), 0, 8)
		idx, _ := strconv.ParseUint(q.Get("idx"), 0, 8)
		cmd, data := o.Request(byte(page), byte(reg), byte(idx), nil, cmdRead, 2)
		resp := map[string]interface{}{"cmd": int(cmd)}
		if data != nil {
			resp["hex"] = hex.EncodeToString(data)
		} else {
			resp["hex"] = nil
		}
		writeJSON(w, 200, resp)
	case r.URL.Path == "/api/discover" && r.Method == http.MethodGet:
		iface := r.URL.Query().Get("iface")
		if iface == "" {
			writeJSON(w, 400, map[string]string{"error": "нужен iface"})
			return
		}
		found, err := Discover(iface, 3, 800*time.Millisecond)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]interface{}{"found": found})
	case r.URL.Path == "/api/olts":
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, 200, map[string]interface{}{"olts": s.list()})
		case http.MethodPost:
			s.addOlt(w, r)
		case http.MethodDelete:
			s.delOlt(w, r)
		default:
			writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		}
	case r.URL.Path == "/api/command" && r.Method == http.MethodPost:
		s.handleCommand(w, r)
	case r.URL.Path == "/api/onu/action" && r.Method == http.MethodPost:
		s.handleOnu(w, r)
	default:
		writeJSON(w, 404, map[string]string{"error": "not found"})
	}
}

// Discover — поиск всех OLT в сегменте: broadcast-запрос читает версию.
func Discover(iface string, rounds int, wait time.Duration) ([]Found, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("bad iface %q: %w", iface, err)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(ethType)))
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{
		Protocol: htons(ethType), Ifindex: ifi.Index}); err != nil {
		return nil, err
	}
	tv := syscall.Timeval{Usec: 200000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	found := map[string]string{}
	buf := make([]byte, 4096)
	for i := 0; i < rounds; i++ {
		seq := uint16(time.Now().UnixNano())
		payload := make([]byte, 12)
		copy(payload, magic)
		binary.BigEndian.PutUint16(payload[4:], seq)
		binary.BigEndian.PutUint16(payload[6:], 12)
		payload[8], payload[9], payload[10], payload[11] = cmdRead, 0x00, 0x00, 0xFF
		payload = append(payload, make([]byte, reqDataLen)...)
		frame := make([]byte, 14+len(payload))
		for j := 0; j < 6; j++ {
			frame[j] = 0xFF
		}
		copy(frame[6:12], ifi.HardwareAddr)
		binary.BigEndian.PutUint16(frame[12:14], ethType)
		copy(frame[14:], payload)
		_ = syscall.Sendto(fd, frame, 0,
			&syscall.SockaddrLinklayer{Ifindex: ifi.Index, Halen: 6,
				Addr: [8]uint8{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}})

		deadline := time.Now().Add(wait)
		for time.Now().Before(deadline) {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				continue
			}
			if n < 26 || binary.BigEndian.Uint16(buf[12:14]) != ethType {
				continue
			}
			rpl := buf[14:n]
			if len(rpl) < 12 || !bytes.Equal(rpl[:4], magic) {
				continue
			}
			if binary.BigEndian.Uint16(rpl[4:6]) != seq {
				continue
			}
			rlen := int(binary.BigEndian.Uint16(rpl[6:8]))
			end := rlen
			if end > len(rpl) {
				end = len(rpl)
			}
			ver := ""
			if end > 12 {
				ver = string(bytes.TrimRight(rpl[12:end], "\x00"))
			}
			found[net.HardwareAddr(buf[6:12]).String()] = ver
		}
	}
	out := []Found{}
	for mac, ver := range found {
		f := Found{MAC: mac, Version: ver}
		if o, err := NewOlt(OltConf{Name: "probe", MAC: mac, Iface: iface}, 1.0); err == nil {
			if sn := o.Read(0x00, 0x08); sn != nil {
				f.Serial = hex.EncodeToString(sn)
			}
		}
		out = append(out, f)
	}
	return out, nil
}

func (s *server) addOlt(w http.ResponseWriter, r *http.Request) {
	var req OltConf
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}
	if req.Name == "" || req.MAC == "" || req.Iface == "" {
		writeJSON(w, 400, map[string]string{"error": "нужны name, mac, iface"})
		return
	}
	o, err := NewOlt(req, s.conf.Timeout)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	s.mu.Lock()
	s.olts[req.Name] = o
	replaced := false
	for i := range s.conf.Olts {
		if s.conf.Olts[i].Name == req.Name {
			s.conf.Olts[i] = req
			replaced = true
		}
	}
	if !replaced {
		s.conf.Olts = append(s.conf.Olts, req)
	}
	err = saveConf(s.confPath, s.conf)
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "не удалось сохранить конфиг"})
		return
	}
	log.Printf("OLT добавлен: %s (%s) на %s", req.Name, req.MAC, req.Iface)
	writeJSON(w, 200, map[string]interface{}{"ok": true})
}

func (s *server) delOlt(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		writeJSON(w, 400, map[string]string{"error": "нужен name"})
		return
	}
	s.mu.Lock()
	delete(s.olts, name)
	kept := make([]OltConf, 0, len(s.conf.Olts))
	for _, x := range s.conf.Olts {
		if x.Name != name {
			kept = append(kept, x)
		}
	}
	s.conf.Olts = kept
	err := saveConf(s.confPath, s.conf)
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "не удалось сохранить конфиг"})
		return
	}
	log.Printf("OLT удалён: %s", name)
	writeJSON(w, 200, map[string]interface{}{"ok": true})
}

func (s *server) handleCommand(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OLT       string `json:"olt"`
		CommandID int    `json:"command_id"`
		Target    *int   `json:"target"`
		Operation string `json:"operation"`
		DataHex   string `json:"data_hex"`
		Confirm   bool   `json:"confirm"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}
	o := s.get(req.OLT)
	if o == nil {
		writeJSON(w, 404, map[string]string{"error": "olt not found"})
		return
	}
	target := 255
	if req.Target != nil {
		target = *req.Target
	}
	if target < 0 || target > 255 {
		writeJSON(w, 400, map[string]string{"error": "target must be 0..255"})
		return
	}
	if req.Operation != "get" && req.Operation != "set" {
		writeJSON(w, 400, map[string]string{"error": "operation must be get|set"})
		return
	}
	if req.Operation == "set" {
		if !s.conf.AllowWrite {
			writeJSON(w, 403, map[string]string{"error": "запись запрещена (allow_write=false)"})
			return
		}
		if !req.Confirm {
			writeJSON(w, 400, map[string]string{"error": "нужен confirm: true"})
			return
		}
	}
	data, err := hex.DecodeString(req.DataHex)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad data_hex"})
		return
	}
	writeJSON(w, 200, o.Command(req.CommandID, target, req.Operation, data))
}

func (s *server) handleOnu(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OLT    string `json:"olt"`
		Idx    int    `json:"idx"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}
	o := s.get(req.OLT)
	if o == nil {
		writeJSON(w, 404, map[string]string{"error": "olt not found"})
		return
	}
	if req.Idx < 0 || req.Idx > 31 {
		writeJSON(w, 400, map[string]string{"error": "bad idx"})
		return
	}
	if !s.conf.AllowWrite {
		writeJSON(w, 403, map[string]string{"error": "запись запрещена (allow_write=false)"})
		return
	}
	ok, info := o.OnuAction(req.Action, req.Idx)
	writeJSON(w, 200, map[string]interface{}{"ok": ok, "info": info})
}

// ---------------------------------------------------------------- main

func main() {
	path := "/etc/oltagent.json"
	if len(os.Args) > 1 {
		path = os.Args[1]
	} else if v := os.Getenv("AGENT_CONF"); v != "" {
		path = v
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("конфиг %s: %v", path, err)
	}
	var conf Config
	if err := json.Unmarshal(raw, &conf); err != nil {
		log.Fatalf("конфиг %s: %v", path, err)
	}
	if conf.Port == 0 {
		conf.Port = 8199
	}
	if conf.Listen == "" {
		conf.Listen = "0.0.0.0"
	}
	if conf.Timeout == 0 {
		conf.Timeout = 1.0
	}

	srv := &server{conf: conf, olts: map[string]*Olt{}, confPath: path}
	for _, oc := range conf.Olts {
		o, err := NewOlt(oc, conf.Timeout)
		if err != nil {
			log.Fatalf("OLT %s: %v", oc.Name, err)
		}
		srv.olts[oc.Name] = o
	}
	addr := fmt.Sprintf("%s:%d", conf.Listen, conf.Port)
	log.Printf("oltagent слушает %s, OLT: %s, allow_write=%v", addr, names(srv.olts), conf.AllowWrite)
	if err := http.ListenAndServe(addr, srv); err != nil {
		log.Fatal(err)
	}
}

func names(m map[string]*Olt) string {
	out := ""
	for n := range m {
		if out != "" {
			out += ", "
		}
		out += n
	}
	if out == "" {
		return "нет"
	}
	return out
}
