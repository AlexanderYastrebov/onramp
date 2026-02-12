// The MIT License (MIT)
//
// # Copyright (c) 2026 Alexander Yastrebov
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

// Onramp virtual machine implemented in Go.
package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"runtime/debug"
	"strings"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	os.Exit(main1())
}

func main1() int {
	disasm := flag.Bool("disassemble", false, "disassemble byte code")
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		return 1
	}
	args := flag.Args()
	byteCode := must(os.ReadFile(args[0]))

	if *disasm {
		return disassemble(byteCode)
	}

	return must(new(vm).eval(byteCode, args))
}

func disassemble(byteCode []byte) int {
	for addr := 0; addr < len(byteCode); addr += 4 {
		inst := instruction(binary.LittleEndian.Uint32(byteCode[addr:]))
		fmt.Printf("%04x: %s\n", addr, inst)
	}
	return 0
}

type vm struct {
	regs     [16]uint32
	mem      []byte
	codeAddr uint32
	inst     instruction
	instAddr uint32
	files    []*os.File
	halt     bool
	exitCode int
}

type register uint32

const (
	r0 register = iota
	r1
	r2
	r3
	r4
	r5
	r6
	r7
	r8
	r9
	ra
	rb
	rsp
	rfp
	rpp
	rip
)

type processInfo struct {
	Version                uint32 //	int	Always 2 for this version.
	HeapStartAddress       uint32 //	void*	Address of the free memory region provided by the VM.
	SystemCallTableAddress uint32 //	void*	Table of system calls.
	InputStreamHandle      uint32 //	int	File handle of input stream, or -1 if input is not supported
	OutputStreamHandle     uint32 //	int	File handle of output stream, can match input
	ErrorStreamHandle      uint32 //	int	File handle of error stream, can match output and input
	CommandLineArguments   uint32 //	char**	Null-terminated array of null-terminated strings.
	EnvironmentVariables   uint32 //	char**	Null-terminated array of null-terminated strings of form "key=value".
	WorkingDirectory       uint32 //	char*	Directory in which the program is being run.
	Capabilities           uint32 //	int	Flags indicating the capabilities and environment of the VM.
	SystemCallCount        uint32 //	int	Number of entries in the system call table.
	ProcessInfoCount       uint32 //	int	Number of entries in the process info table.
}

const (
	processInfoCount = 12
	processInfoSize  = processInfoCount * 4
)

type syscall struct {
	rip, r9 uint32
}

const (
	syscallCount     = 25
	syscallTableSize = syscallCount * 8
)

type argv []string

func (a argv) write(b *bytes.Buffer) int {
	n := b.Len()
	addr := n + 4*(len(a)+1)
	for _, arg := range a {
		binary.Write(b, binary.LittleEndian, uint32(addr))
		addr += len(arg) + 1
	}
	binary.Write(b, binary.LittleEndian, uint32(0))
	for _, arg := range a {
		b.WriteString(arg)
		b.WriteByte(0)
	}
	return b.Len() - n
}

func (vm *vm) eval(byteCode []byte, args []string) (int, error) {
	vm.init(byteCode, args)
	vm.run()
	return vm.exitCode, nil
}

func (vm *vm) init(byteCode []byte, args []string) {
	// Skip wrapper script
	if bytes.HasPrefix(byteCode, []byte("#!")) || bytes.HasPrefix(byteCode, []byte("REM")) {
		byteCode = byteCode[128:]
	}
	const (
		heapSize  = 16 * 1024 * 1024
		stackSize = 16 * 1024 * 1024
	)

	workDir := must(os.Getwd())
	pi := processInfo{
		Version:            3,
		InputStreamHandle:  0,
		OutputStreamHandle: 1,
		ErrorStreamHandle:  2,
		Capabilities:       0b010,
		SystemCallCount:    syscallCount,
		ProcessInfoCount:   processInfoCount,
	}

	mem := new(bytes.Buffer)
	aligned := func(addr uint32) uint32 {
		if r := addr % 4; r != 0 {
			return addr + 4 - r
		}
		return addr
	}
	align := func() uint32 {
		addr := uint32(mem.Len())
		for range aligned(addr) - addr {
			mem.WriteByte(0)
		}
		return uint32(mem.Len())
	}
	pi.WorkingDirectory = align()
	mem.WriteString(workDir)
	mem.WriteByte(0)

	pi.CommandLineArguments = align()
	argv(args).write(mem)

	pi.EnvironmentVariables = align()
	argv([]string{}).write(mem)

	pi.SystemCallTableAddress = align()
	syscallTrampolineAddress := pi.SystemCallTableAddress + syscallTableSize + processInfoSize
	for n := range syscallCount {
		if n < len(syscalls) {
			binary.Write(mem, binary.LittleEndian, syscall{rip: syscallTrampolineAddress, r9: uint32(n)})
		} else {
			binary.Write(mem, binary.LittleEndian, syscall{rip: 0, r9: 0})
		}
	}
	processInfoAddress := align()
	pi.HeapStartAddress = aligned(processInfoAddress + processInfoSize + 4 + uint32(len(byteCode)))
	binary.Write(mem, binary.LittleEndian, &pi)
	binary.Write(mem, binary.LittleEndian, uint32(0x7f)) // syscall tramoline instruction 0x7f 00 00 00

	byteCodeAddress := align()
	io.Copy(mem, bytes.NewReader(byteCode))

	align()
	for range heapSize + stackSize {
		mem.WriteByte(0)
	}
	vm.mem = mem.Bytes()
	vm.codeAddr = byteCodeAddress

	clear(vm.regs[:])
	vm.regs[r0] = processInfoAddress
	vm.regs[rsp] = pi.HeapStartAddress + heapSize + stackSize
	vm.regs[rpp] = byteCodeAddress
	vm.regs[rip] = byteCodeAddress

	vm.files = []*os.File{os.Stdin, os.Stdout, os.Stderr}
}

func (vm *vm) run() {
	defer func() {
		if r := recover(); r != nil {
			vm.debug("error: %v", r)
			vm.dump()
			debug.PrintStack()
			vm.exitCode = 125
		}
	}()
	for !vm.halt {
		vm.instAddr = vm.regs[rip]
		vm.inst = instruction(vm.word(vm.instAddr))

		vm.regs[rip] += 4
		vm.inst.eval(vm)

		// vm.debug("%04x: %-14s  ; %s  r0: %x r1: %x r2: %x r3: %x r9: %x",
		// 	vm.instAddr-vm.codeAddr, vm.inst, vm.inst.hex(),
		// 	vm.regs[r0], vm.regs[r1], vm.regs[r2], vm.regs[r3], vm.regs[r9])

		// vm.dump()
	}
}

func (vm *vm) word(addr uint32) uint32 {
	return binary.LittleEndian.Uint32(vm.mem[addr:])
}

func (vm *vm) putword(addr uint32, v uint32) {
	binary.LittleEndian.PutUint32(vm.mem[addr:], v)
}

func (vm *vm) putdword(addr uint32, v uint64) {
	binary.LittleEndian.PutUint64(vm.mem[addr:], v)
}

func (vm *vm) cstring(addr uint32) string {
	var sb strings.Builder
	const maxLen = 100
	for range maxLen {
		if b := vm.mem[addr]; b != 0 {
			sb.WriteByte(b)
			addr++
		} else {
			return sb.String()
		}
	}
	panic("string is too long")
}

func (vm *vm) debug(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

func (vm *vm) dump() {
	vm.debug("%04x: %s   ; %s", vm.instAddr-vm.codeAddr, vm.inst.hex(), vm.inst)
	vm.debug("  r0: %08x", vm.regs[r0])
	vm.debug("  r1: %08x", vm.regs[r1])
	vm.debug("  r2: %08x", vm.regs[r2])
	vm.debug("  r3: %08x", vm.regs[r3])
	vm.debug("  r4: %08x", vm.regs[r4])
	vm.debug("  r5: %08x", vm.regs[r5])
	vm.debug("  r6: %08x", vm.regs[r6])
	vm.debug("  r7: %08x", vm.regs[r7])
	vm.debug("  r8: %08x", vm.regs[r8])
	vm.debug("  r9: %08x", vm.regs[r9])
	vm.debug("  ra: %08x", vm.regs[ra])
	vm.debug("  rb: %08x", vm.regs[rb])
	vm.debug(" rsp: %08x", vm.regs[rsp])
	vm.debug(" rfp: %08x", vm.regs[rfp])
	vm.debug(" rpp: %08x", vm.regs[rpp])
	vm.debug(" rip: %08x", vm.regs[rip])
}

func panicf(format string, args ...any) {
	panic(fmt.Sprintf(format, args...))
}

func (vm *vm) xxx(inst instruction) {
	panicf("instruction %02x is not implemented", inst&0xff)
}

// 0x70 <r:dest> <m:arg1> <m:arg2>
func (vm *vm) add(inst instruction) {
	dest, arg1, arg2 := vm.rmm(inst)
	vm.regs[dest] = arg1 + arg2
}

// 0x71 <r:dest> <m:arg1> <m:arg2>
func (vm *vm) sub(inst instruction) {
	dest, arg1, arg2 := vm.rmm(inst)
	vm.regs[dest] = arg1 - arg2
}

// 0x72 <r:dest> <m:arg1> <m:arg2>
func (vm *vm) mul(inst instruction) {
	dest, arg1, arg2 := vm.rmm(inst)
	vm.regs[dest] = arg1 * arg2
}

// 0x72 divu <r:dest> <m:arg1> <m:arg2>
func (vm *vm) divu(inst instruction) {
	dest, arg1, arg2 := vm.rmm(inst)
	vm.regs[dest] = arg1 / arg2
}

// 0x74 <r:dest> <m:arg1> <m:arg2>
func (vm *vm) and(inst instruction) {
	dest, arg1, arg2 := vm.rmm(inst)
	vm.regs[dest] = arg1 & arg2
}

// 0x75 <r:dest> <m:arg1> <m:arg2>
func (vm *vm) or(inst instruction) {
	dest, arg1, arg2 := vm.rmm(inst)
	vm.regs[dest] = arg1 | arg2
}

// 0x76 <r:dest> <m:arg1> <m:arg2>
func (vm *vm) shl(inst instruction) {
	dest, arg1, arg2 := vm.rmm(inst)
	vm.regs[dest] = arg1 << arg2
}

// 0x77 <r:dest> <m:arg1> <m:arg2>
func (vm *vm) shru(inst instruction) {
	dest, arg1, arg2 := vm.rmm(inst)
	vm.regs[dest] = arg1 >> arg2
}

// 0x78 <r:dest> <m:base> <m:offset>
func (vm *vm) ldw(inst instruction) {
	dest, base, offset := vm.rmm(inst)
	vm.regs[dest] = vm.word(base + offset)
}

// 0x79 <m:src> <m:base> <m:offset>
func (vm *vm) stw(inst instruction) {
	src, base, offset := vm.mmm(inst)
	binary.LittleEndian.PutUint32(vm.mem[base+offset:], src)
}

// 0x7A <r:dest> <m:base> <m:offset>
func (vm *vm) ldb(inst instruction) {
	dest, base, offset := vm.rmm(inst)
	vm.regs[dest] = uint32(vm.mem[base+offset])
}

// 0x7B <m:src> <m:base> <m:offset>
func (vm *vm) stb(inst instruction) {
	src, base, offset := vm.mmm(inst)
	vm.mem[base+offset] = byte(src & 0xff)
}

// 0x7C <r:dest> <i:low> <i:high>
func (vm *vm) ims(inst instruction) {
	dest, low, high := vm.rii(inst)
	vm.regs[dest] = (vm.regs[dest] << 16) | (high << 8) | low
}

// 0x7D <r:dest> <m:arg1> <m:arg2>
func (vm *vm) ltu(inst instruction) {
	dest, arg1, arg2 := vm.rmm(inst)
	if arg1 < arg2 {
		vm.regs[dest] = 1
	} else {
		vm.regs[dest] = 0
	}
}

// 0x7e <m:pred> <i:low> <i:high>
func (vm *vm) jz(inst instruction) {
	if vm.m(inst.a1()) == 0 {
		low, high := vm.i(inst.a2()), vm.i(inst.a3())
		vm.regs[rip] += 4 * signext16((high<<8)|low)
	}
}

func signext16(x uint32) uint32 {
	if x < 0x8000 {
		return x
	}
	return x | 0xffff0000
}

// 0x7f <r9:syscall number>
func (vm *vm) sys(inst instruction) {
	syscall := int(vm.regs[r9])
	if syscall < len(syscalls) {
		syscalls[syscall](vm)
		if !vm.halt {
			vm.regs[rip] = vm.word(vm.regs[rsp])
		}
		return
	}
	panicf("unsupported syscall: %d", syscall)
}

func (vm *vm) todo() {
	syscall := int(vm.regs[r9])
	panicf("TODO syscall: %d", syscall)
}

func (vm *vm) exit() {
	vm.halt = true
	vm.exitCode = int(vm.regs[r0])
}

func (vm *vm) time() {
	addr := vm.regs[r0]
	unix := time.Now().UnixNano()
	s := unix / 1e9
	n := unix % 1e9
	vm.putdword(addr, uint64(s))
	vm.putword(addr+8, uint32(n&0xffffffff))
	vm.regs[r0] = 0
}

func (vm *vm) fopen() {
	path, writable := vm.regs[r0], vm.regs[r1]
	name := vm.cstring(path)
	if writable == 0 {
		f, err := os.Open(name)
		if errors.Is(err, fs.ErrNotExist) {
			vm.regs[r0] = syscallPathDoesNotExist
			return
		} else if err != nil {
			vm.regs[r0] = syscallGenericError
			return
		}
		vm.files = append(vm.files, f)
	} else {
		f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o644)
		if err != nil {
			vm.regs[r0] = syscallGenericError
			return
		}
		vm.files = append(vm.files, f)
	}
	vm.regs[r0] = uint32(len(vm.files) - 1)
}

func (vm *vm) fclose() {
	file := int(vm.regs[r0])
	if file > 2 {
		err := vm.files[file].Close()
		if err != nil {
			vm.regs[r0] = syscallGenericError
			return
		}
		vm.files[file] = nil
	}
	vm.regs[r0] = 0
}

func (vm *vm) fread() {
	file, buffer, count := vm.regs[r0], vm.regs[r1], vm.regs[r2]
	n, err := vm.files[file].Read(vm.mem[buffer : buffer+count])
	if err != nil && err != io.EOF {
		vm.regs[r0] = syscallInputOutputError
		return
	}
	vm.regs[r0] = uint32(n)
}

func (vm *vm) fwrite() {
	file, data, count := vm.regs[r0], vm.regs[r1], vm.regs[r2]
	n, err := vm.files[file].Write(vm.mem[data : data+count])
	if err != nil {
		vm.regs[r0] = syscallInputOutputError
		return
	}
	vm.regs[r0] = uint32(n)
}

func (vm *vm) fseek() {
	file, base, low, high := vm.regs[r0], vm.regs[r1], vm.regs[r2], vm.regs[r3]
	if file <= 2 {
		vm.regs[r0] = syscallGenericError
		return
	}
	offset := int64(high)<<32 | int64(low)
	_, err := vm.files[file].Seek(offset, int(base))
	if err != nil {
		vm.regs[r0] = syscallGenericError
		return
	}
	vm.regs[r0] = 0
}

func (vm *vm) ftell() {
	file, pos := vm.regs[r0], vm.regs[r1]
	if file <= 2 {
		vm.regs[r0] = syscallGenericError
		return
	}
	offset, err := vm.files[file].Seek(0, 1)
	if err != nil {
		vm.regs[r0] = syscallGenericError
		return
	}
	vm.putdword(pos, uint64(offset))
	vm.regs[r0] = 0
}

func (vm *vm) ftrunc() {
	file, low, high := vm.regs[r0], vm.regs[r1], vm.regs[r2]
	err := vm.files[file].Truncate(int64(high)<<32 | int64(low))
	if err != nil {
		vm.regs[r0] = syscallGenericError
		return
	}
	vm.regs[r0] = 0
}

func (vm *vm) r(b byte) register {
	if b>>4 == 0x08 {
		return register(b - 0x80)
	}
	panicf("invalid register: %x", b)
	return 0
}

func (vm *vm) m(b byte) uint32 {
	if b>>4 == 0x08 {
		return vm.regs[b&0x0f]
	} else if b <= 0x7f {
		return uint32(b)
	} else {
		return 0xffffff00 | uint32(b)
	}
}

func (vm *vm) i(b byte) uint32 {
	return uint32(b)
}

func (vm *vm) rmm(inst instruction) (register, uint32, uint32) {
	return vm.r(inst.a1()), vm.m(inst.a2()), vm.m(inst.a3())
}

func (vm *vm) mmm(inst instruction) (uint32, uint32, uint32) {
	return vm.m(inst.a1()), vm.m(inst.a2()), vm.m(inst.a3())
}

func (vm *vm) rii(inst instruction) (register, uint32, uint32) {
	return vm.r(inst.a1()), vm.i(inst.a2()), vm.i(inst.a3())
}

type instruction uint32

func (inst instruction) a(i int) byte {
	return byte((inst >> (8 * i)) & 0xff)
}

func (inst instruction) a1() byte {
	return byte((inst >> 8) & 0xff)
}

func (inst instruction) a2() byte {
	return byte((inst >> 16) & 0xff)
}

func (inst instruction) a3() byte {
	return byte((inst >> 24) & 0xff)
}

func (inst instruction) eval(vm *vm) {
	opCode := byte(inst & 0xff)
	if opCode < 0x70 || opCode > 0x7f {
		panicf("invalid opcode: %02x", opCode)
	}
	instructions[opCode-0x70](vm, inst)
}

func (inst instruction) hex() string {
	var bi [4]byte
	binary.LittleEndian.PutUint32(bi[:], uint32(inst))
	return fmt.Sprintf("% X", bi)
}

func (inst instruction) String() string {
	opCode := byte(inst & 0xff)
	if opCode < 0x70 || opCode > 0x7f {
		return inst.hex()
	}
	f := instructionFormats[opCode-0x70]

	var sb strings.Builder
	sb.WriteString(f.name)

	for i, arg := range f.args {
		sb.WriteByte(' ')
		b := inst.a(i + 1)
		switch arg {
		case 'r':
			reg := int(b - 0x80)
			if reg < len(registerNames) {
				sb.WriteString(registerNames[reg])
			} else {
				return inst.hex()
			}
		case 'm':
			if b>>4 == 0x08 {
				sb.WriteString(registerNames[b&0x0f])
			} else {
				fmt.Fprintf(&sb, "%d", b)
			}
		case 'i':
			fmt.Fprintf(&sb, "%d", b)
		case 's': // ims
			low, high := uint16(inst.a2()), uint16(inst.a3())
			u := high<<8 | low
			fmt.Fprintf(&sb, "0x%X", u)

		case 'z': // jz
			low, high := uint32(inst.a2()), uint32(inst.a3())
			s := signext16(high<<8 | low)
			fmt.Fprintf(&sb, "%d", s)
		}
	}
	return sb.String()
}

var instructions = [16]func(*vm, instruction){
	(*vm).add,  // 0x70
	(*vm).sub,  // 0x71
	(*vm).mul,  // 0x72
	(*vm).divu, // 0x73
	(*vm).and,  // 0x74
	(*vm).or,   // 0x75
	(*vm).shl,  // 0x76
	(*vm).shru, // 0x77
	(*vm).ldw,  // 0x78
	(*vm).stw,  // 0x79
	(*vm).ldb,  // 0x7a
	(*vm).stb,  // 0x7b
	(*vm).ims,  // 0x7c
	(*vm).ltu,  // 0x7d
	(*vm).jz,   // 0x7e
	(*vm).sys,  // 0x7f
}

var instructionFormats = []struct {
	name, args string
}{
	{"add", "rmm"},
	{"sub", "rmm"},
	{"mul", "rmm"},
	{"divu", "rmm"},
	{"and", "rmm"},
	{"or", "rmm"},
	{"shl", "rmm"},
	{"shru", "rmm"},
	{"ldw", "rmm"},
	{"stw", "mmm"},
	{"ldb", "rmm"},
	{"stb", "mmm"},
	{"ims", "rs"},
	{"ltu", "rmm"},
	{"jz", "mz"},
	{"sys", "iii"},
}

var registerNames = []string{
	"r0",
	"r1",
	"r2",
	"r3",
	"r4",
	"r5",
	"r6",
	"r7",
	"r8",
	"r9",
	"ra",
	"rb",
	"rsp",
	"rfp",
	"rpp",
	"rip",
}

var syscalls = []func(*vm){
	(*vm).exit,   // 0
	(*vm).todo,   // 1
	(*vm).time,   // 2
	(*vm).fopen,  // 3
	(*vm).fclose, // 4
	(*vm).fread,  // 5
	(*vm).fwrite, // 6
	(*vm).fseek,  // 7
	(*vm).ftell,  // 8
	(*vm).ftrunc, // 9
}

const (
	syscallGenericError     = 0xFFFFFFFF
	syscallPathDoesNotExist = 0xFFFFFFFE
	syscallInputOutputError = 0xFFFFFFFD
	syscallNotSupported     = 0xFFFFFFFC // (by VM or by host environment)
)
