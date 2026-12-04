package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// A small DHCP server for the setup Wi-Fi only: addresses 10.42.0.10-250,
// the box as router and DNS (so every name leads to the portal). Bound to the
// access point's interface, so it never answers on the home network.
//
// No captive-portal option (RFC 8910, 114): it must name an HTTPS Captive Portal
// API (RFC 8908), and iPhones given a plain http:// page there skip their usual
// check and never open the portal. Phones find it with their probe instead.

const (
	dhcpDiscover = 1
	dhcpOffer    = 2
	dhcpRequest  = 3
	dhcpAck      = 5
	dhcpNak      = 6
	dhcpRelease  = 7
	leaseSecs    = 3600
	poolFirst    = 10
	poolLast     = 250
)

var magicCookie = []byte{99, 130, 83, 99}

// DHCPServer hands out leases on the setup Wi-Fi.
type DHCPServer struct {
	mu     sync.Mutex
	leases map[string]net.IP // by MAC
	Portal string            // option 114, if set (an RFC 8908 HTTPS API URL only)
}

func NewDHCPServer() *DHCPServer {
	return &DHCPServer{leases: map[string]net.IP{}}
}

type dhcpPacket struct {
	op      byte
	xid     []byte
	flags   []byte
	ciaddr  net.IP
	chaddr  net.HardwareAddr
	msgType byte
	reqIP   net.IP
	server  net.IP
}

func parseDHCP(b []byte) (*dhcpPacket, error) {
	if len(b) < 240 || b[0] != 1 || b[1] != 1 || b[2] != 6 || string(b[236:240]) != string(magicCookie) {
		return nil, errors.New("not a DHCP request")
	}
	p := &dhcpPacket{op: b[0], xid: b[4:8], flags: b[10:12], ciaddr: net.IP(b[12:16]), chaddr: net.HardwareAddr(b[28:34])}
	for i := 240; i < len(b); {
		code := b[i]
		if code == 255 {
			break
		}
		if code == 0 {
			i++
			continue
		}
		if i+1 >= len(b) || i+2+int(b[i+1]) > len(b) {
			return nil, errors.New("truncated option")
		}
		v := b[i+2 : i+2+int(b[i+1])]
		switch code {
		case 53:
			if len(v) == 1 {
				p.msgType = v[0]
			}
		case 50:
			if len(v) == 4 {
				p.reqIP = net.IP(v)
			}
		case 54:
			if len(v) == 4 {
				p.server = net.IP(v)
			}
		}
		i += 2 + len(v)
	}
	if p.msgType == 0 {
		return nil, errors.New("no message type")
	}
	return p, nil
}

// lease is the MAC's address, given out now if it has none. Nil when the pool is full.
func (s *DHCPServer) lease(mac string) net.IP {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ip, ok := s.leases[mac]; ok {
		return ip
	}
	used := map[byte]bool{}
	for _, ip := range s.leases {
		used[ip[3]] = true
	}
	for h := poolFirst; h <= poolLast; h++ {
		if !used[byte(h)] {
			ip := net.IPv4(10, 42, 0, byte(h)).To4()
			s.leases[mac] = ip
			return ip
		}
	}
	return nil
}

// Answer is the reply to one packet, or nil for none.
func (s *DHCPServer) Answer(req []byte) []byte {
	p, err := parseDHCP(req)
	if err != nil {
		return nil
	}
	mac := p.chaddr.String()
	switch p.msgType {
	case dhcpDiscover:
		if ip := s.lease(mac); ip != nil {
			return s.reply(p, dhcpOffer, ip)
		}
	case dhcpRequest:
		if p.server != nil && !p.server.Equal(apIP) {
			return nil // it chose another server
		}
		want := p.reqIP
		if want == nil {
			want = p.ciaddr
		}
		ip := s.lease(mac)
		if ip != nil && want.Equal(ip) {
			return s.reply(p, dhcpAck, ip)
		}
		return s.reply(p, dhcpNak, net.IPv4zero.To4())
	case dhcpRelease:
		s.mu.Lock()
		delete(s.leases, mac)
		s.mu.Unlock()
	}
	return nil
}

func (s *DHCPServer) reply(p *dhcpPacket, kind byte, ip net.IP) []byte {
	b := make([]byte, 240, 320)
	b[0], b[1], b[2] = 2, 1, 6
	copy(b[4:8], p.xid)
	copy(b[10:12], p.flags)
	copy(b[16:20], ip.To4())
	copy(b[20:24], apIP)
	copy(b[28:34], p.chaddr)
	copy(b[236:240], magicCookie)
	opt := func(code byte, v ...byte) { b = append(append(b, code, byte(len(v))), v...) }
	opt(53, kind)
	opt(54, apIP...)
	if kind != dhcpNak {
		var lt [4]byte
		binary.BigEndian.PutUint32(lt[:], leaseSecs)
		opt(51, lt[:]...)
		opt(1, 255, 255, 255, 0)
		opt(3, apIP...)
		opt(6, apIP...)
		if s.Portal != "" {
			opt(114, []byte(s.Portal)...)
		}
	}
	return append(b, 255)
}

// Serve answers on ifname until ctx ends.
func (s *DHCPServer) Serve(ctx context.Context, ifname string) error {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			// This interface only: never answer DHCP on the home network.
			serr = errors.Join(
				unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, ifname),
				unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1),
				unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1),
			)
		}); err != nil {
			return err
		}
		return serr
	}}
	conn, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:67")
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); conn.Close() }()
	buf := make([]byte, 1500)
	bcast := &net.UDPAddr{IP: net.IPv4bcast, Port: 68}
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if out := s.Answer(buf[:n]); out != nil {
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = conn.WriteTo(out, bcast)
		}
	}
}
