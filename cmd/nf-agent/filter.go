package main

import "golang.org/x/net/bpf"

// listenPorts are the UDP ports whose packets the listener reads, as source
// or destination: DHCP, NetBIOS name service, mDNS and LLMNR.
var listenPorts = []uint32{portDHCPServer, portDHCPClient, portNBNS, portMDNS, portLLMNR}

// listenFilter is the socket filter for the listener: ARP, the IPv6
// neighbour discovery messages it reads (router advertisement, neighbour
// solicitation and advertisement), and unfragmented UDP over IPv4 or IPv6
// to or from listenPorts. Everything else stays in the kernel.
func listenFilter() []bpf.Instruction {
	const (
		accept = "accept"
		reject = "reject"
		v4     = "v4"
		v6     = "v6"
	)
	var a asm
	a.ins(bpf.LoadAbsolute{Off: 12, Size: 2})
	a.jump(bpf.JumpEqual, etherARP, accept, "")
	a.jump(bpf.JumpEqual, etherIPv4, v4, "")
	a.jump(bpf.JumpEqual, etherIPv6, v6, reject)

	a.label(v4)
	a.ins(bpf.LoadAbsolute{Off: 23, Size: 1})
	a.jump(bpf.JumpEqual, 17, "", reject)
	a.ins(bpf.LoadAbsolute{Off: 20, Size: 2})
	a.jump(bpf.JumpBitsSet, 0x3fff, reject, "")
	a.ins(bpf.LoadMemShift{Off: 14})
	a.ins(bpf.LoadIndirect{Off: 14, Size: 2})
	for _, p := range listenPorts {
		a.jump(bpf.JumpEqual, p, accept, "")
	}
	a.ins(bpf.LoadIndirect{Off: 16, Size: 2})
	for _, p := range listenPorts {
		a.jump(bpf.JumpEqual, p, accept, "")
	}
	a.goTo(reject)

	a.label(v6)
	a.ins(bpf.LoadAbsolute{Off: 20, Size: 1})
	a.jump(bpf.JumpEqual, 17, "v6udp", "")
	a.jump(bpf.JumpEqual, 58, "", reject)
	a.ins(bpf.LoadAbsolute{Off: 54, Size: 1})
	a.jump(bpf.JumpLessThan, 134, reject, "")
	a.jump(bpf.JumpGreaterThan, 136, reject, accept)
	a.label("v6udp")
	a.ins(bpf.LoadAbsolute{Off: 54, Size: 2})
	for _, p := range listenPorts {
		a.jump(bpf.JumpEqual, p, accept, "")
	}
	a.ins(bpf.LoadAbsolute{Off: 56, Size: 2})
	for _, p := range listenPorts {
		a.jump(bpf.JumpEqual, p, accept, "")
	}

	a.label(reject)
	a.ins(bpf.RetConstant{Val: 0})
	a.label(accept)
	a.ins(bpf.RetConstant{Val: 0x40000})
	return a.assemble()
}

// asm puts a BPF program together with jumps to named places, so the skip
// counts need not be worked out by hand.
type asm struct {
	items  []asmItem
	labels map[string]int
}

type asmItem struct {
	ins        bpf.Instruction
	cond       bpf.JumpTest
	val        uint32
	jt, jf, to string
	kind       int // 0 instruction, 1 conditional jump, 2 jump
}

func (a *asm) ins(i bpf.Instruction) { a.items = append(a.items, asmItem{ins: i}) }

// jump goes to t when the test holds and to f when not; "" is the next
// instruction.
func (a *asm) jump(c bpf.JumpTest, v uint32, t, f string) {
	a.items = append(a.items, asmItem{kind: 1, cond: c, val: v, jt: t, jf: f})
}

func (a *asm) goTo(to string) { a.items = append(a.items, asmItem{kind: 2, to: to}) }

func (a *asm) label(name string) {
	if a.labels == nil {
		a.labels = map[string]int{}
	}
	a.labels[name] = len(a.items)
}

func (a *asm) assemble() []bpf.Instruction {
	skip := func(from int, to string) uint8 {
		if to == "" {
			return 0
		}
		at, ok := a.labels[to]
		if !ok || at <= from || at-from-1 > 255 {
			panic("bpf: bad jump to " + to)
		}
		return uint8(at - from - 1)
	}
	out := make([]bpf.Instruction, len(a.items))
	for i, it := range a.items {
		switch it.kind {
		case 0:
			out[i] = it.ins
		case 1:
			out[i] = bpf.JumpIf{Cond: it.cond, Val: it.val, SkipTrue: skip(i, it.jt), SkipFalse: skip(i, it.jf)}
		case 2:
			out[i] = bpf.Jump{Skip: uint32(skip(i, it.to))}
		}
	}
	return out
}
