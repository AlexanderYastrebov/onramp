package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(1)
	}
	byteCode := must(os.ReadFile(flag.Arg(0)))

	os.Exit(must(new(vm).eval(byteCode)))
}

type vm struct {
	regs     [16]uint32
	mem      []byte
	inst     instruction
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

func (vm *vm) eval(byteCode []byte) (int, error) {
	vm.init(byteCode)
	vm.run()
	return vm.exitCode, nil
}

func (vm *vm) init(byteCode []byte) {
	syscallTrampolineAddress := uint32(processInfoSize + syscallTableSize)
	byteCodeAddress := syscallTrampolineAddress + 4
	heapStart := byteCodeAddress + uint32(len(byteCode))
	const heapSize = 1024

	mem := new(bytes.Buffer)
	mem.Grow(int(heapStart + heapSize))
	binary.Write(mem, binary.LittleEndian, processInfo{
		Version:                3,
		HeapStartAddress:       heapStart,
		SystemCallTableAddress: processInfoSize,
		SystemCallCount:        syscallCount,
		ProcessInfoCount:       processInfoCount,
	})
	for i := range syscallCount {
		n := uint32(min(i, len(syscalls))) // syscall number or len(syscalls) for unimplemented
		binary.Write(mem, binary.LittleEndian, syscall{rip: syscallTrampolineAddress, r9: n})
	}
	binary.Write(mem, binary.LittleEndian, uint32(0x7f)) // syscall instruction 0x7e 00 00 00
	io.Copy(mem, bytes.NewReader(byteCode))
	for range heapSize {
		mem.WriteByte(0)
	}
	vm.mem = mem.Bytes()

	clear(vm.regs[:])
	vm.regs[r0] = 0
	vm.regs[rip] = byteCodeAddress
}

func (vm *vm) run() {
	defer func() {
		if r := recover(); r != nil {
			vm.dump()
			panic(r)
		}
	}()
	for !vm.halt {
		vm.inst = instruction(binary.LittleEndian.Uint32(vm.mem[vm.regs[rip]:]))
		vm.regs[rip] += 4
		vm.inst.eval(vm)
	}
}

func (vm *vm) debug(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

func (vm *vm) dump() {
	vm.debug("inst: %08x", vm.inst)
	vm.debug("  r0: %08x", vm.regs[r0])
	vm.debug("  r8: %08x", vm.regs[r8])
	vm.debug("  r9: %08x", vm.regs[r9])
	vm.debug(" rip: %08x", vm.regs[rip])
}

func (vm *vm) unimplemented(inst instruction) {
	vm.debug("instruction %02x is not implemented", inst)
	vm.halt = true
}

// 0x70 <r:dest> <m:arg1> <m:arg2>
func (vm *vm) add(inst instruction) {
	vm.regs[vm.r(inst.a1())] = vm.m(inst.a2()) + vm.m(inst.a3())
}

// 0x78 <r:dest> <m:base> <m:offset>
func (vm *vm) ldw(inst instruction) {
	vm.regs[vm.r(inst.a1())] = binary.LittleEndian.Uint32(vm.mem[vm.m(inst.a2())+vm.m(inst.a3()):])
}

// 0x7e <m:pred> <i:low> <i:high>
func (vm *vm) jz(inst instruction) {
	if vm.m(inst.a1()) == 0 {
		vm.regs[rip] += 4 * ((vm.i(inst.a3()) << 8) | vm.i(inst.a2()))
	}
}

// 0x7f 0 0 0, r9: syscall number
func (vm *vm) syscall(inst instruction) {
	syscall := vm.regs[r9]
	if syscall < syscallCount {
		syscalls[syscall](vm)
		return
	}
	panic("unsupported syscall")
}

func (vm *vm) exit() {
	vm.halt = true
	vm.exitCode = int(vm.regs[r0])
}

func (vm *vm) r(b byte) register {
	if b>>4 == 0x08 {
		return register(b - 0x80)
	}
	panic("invalid register")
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

type instruction uint32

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
	opCode := inst & 0xff
	instructions[(opCode-0x70)](vm, inst)
}

var instructions = []func(*vm, instruction){
	(*vm).add,           // 0x70
	(*vm).unimplemented, // 0x71
	(*vm).unimplemented, // 0x72
	(*vm).unimplemented, // 0x73
	(*vm).unimplemented, // 0x74
	(*vm).unimplemented, // 0x75
	(*vm).unimplemented, // 0x75
	(*vm).unimplemented, // 0x77
	(*vm).ldw,           // 0x78
	(*vm).unimplemented, // 0x79
	(*vm).unimplemented, // 0x7a
	(*vm).unimplemented, // 0x7b
	(*vm).unimplemented, // 0x7c
	(*vm).unimplemented, // 0x7d
	(*vm).jz,            // 0x7e
	(*vm).syscall,       // 0x7f
}

var syscalls = []func(*vm){
	(*vm).exit, // 0
}
