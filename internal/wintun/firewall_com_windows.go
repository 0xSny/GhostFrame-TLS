//go:build windows

package wintun

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	netFwIPProtocolTCP = 6
	netFwRuleDirIn     = 1
	netFwActionAllow   = 1
	netFwProfile2All   = 0x7fffffff
)

var (
	// CLSID_NetFwPolicy2: {E2B3C97F-6AE1-41AC-817A-F6F92166D7DD}
	clsidNetFwPolicy2 = windows.GUID{
		Data1: 0xE2B3C97F, Data2: 0x6AE1, Data3: 0x41AC,
		Data4: [8]byte{0x81, 0x7A, 0xF6, 0xF9, 0x21, 0x66, 0xD7, 0xDD},
	}
	// IID_INetFwPolicy2: {98325047-C671-4174-8D81-DEFCD3F03186}
	iidINetFwPolicy2 = windows.GUID{
		Data1: 0x98325047, Data2: 0xC671, Data3: 0x4174,
		Data4: [8]byte{0x8D, 0x81, 0xDE, 0xFC, 0xD3, 0xF0, 0x31, 0x86},
	}
	// CLSID_NetFwRule: {2C5BC43E-3369-4C33-AB0C-BE9469677AF4}
	clsidNetFwRule = windows.GUID{
		Data1: 0x2C5BC43E, Data2: 0x3369, Data3: 0x4C33,
		Data4: [8]byte{0xAB, 0x0C, 0xBE, 0x94, 0x69, 0x67, 0x7A, 0xF4},
	}
	// IID_INetFwRule: {AF230D27-BABA-4E42-ACED-F524F22CFCE2}
	iidINetFwRule = windows.GUID{
		Data1: 0xAF230D27, Data2: 0xBABA, Data3: 0x4E42,
		Data4: [8]byte{0xAC, 0xED, 0xF5, 0x24, 0xF2, 0x2C, 0xFC, 0xE2},
	}
)

func withFwRules(fn func(rules uintptr) error) error {
	return withCOM(func() error {
		var policy uintptr
		r1, _, _ := pCoCreateInstance.Call(
			uintptr(unsafe.Pointer(&clsidNetFwPolicy2)),
			0,
			clsctxInprocServer,
			uintptr(unsafe.Pointer(&iidINetFwPolicy2)),
			uintptr(unsafe.Pointer(&policy)),
		)
		if hr := int32(r1); hr < 0 {
			return fmt.Errorf("CoCreateInstance(NetFwPolicy2): HRESULT 0x%08x", uint32(hr))
		}
		if policy == 0 {
			return fmt.Errorf("CoCreateInstance(NetFwPolicy2): nil object")
		}
		defer comRelease(policy)

		var rules uintptr
		// INetFwPolicy2::get_Rules = vtable slot 18
		r1, _, _ = syscall.SyscallN(
			comVtbl(policy, 18),
			policy,
			uintptr(unsafe.Pointer(&rules)),
		)
		if hr := int32(r1); hr < 0 {
			return fmt.Errorf("INetFwPolicy2::get_Rules: HRESULT 0x%08x", uint32(hr))
		}
		if rules == 0 {
			return fmt.Errorf("INetFwPolicy2::get_Rules: nil rules collection")
		}
		defer comRelease(rules)

		return fn(rules)
	})
}

func fwRulePutBSTR(rule uintptr, slot uintptr, val string, field string) error {
	b, err := sysAllocString(val)
	if err != nil {
		return err
	}
	defer sysFreeString(b)
	r1, _, _ := syscall.SyscallN(comVtbl(rule, slot), rule, b)
	if hr := int32(r1); hr < 0 {
		return fmt.Errorf("INetFwRule::put_%s: HRESULT 0x%08x", field, uint32(hr))
	}
	return nil
}

func fwRulePutInt32(rule uintptr, slot uintptr, val int32, field string) error {
	r1, _, _ := syscall.SyscallN(comVtbl(rule, slot), rule, uintptr(uint32(val)))
	if hr := int32(r1); hr < 0 {
		return fmt.Errorf("INetFwRule::put_%s: HRESULT 0x%08x", field, uint32(hr))
	}
	return nil
}

func ensureSystemTCPFirewallRuleCOM(exePath string) error {
	return withFwRules(func(rules uintptr) error {
		nameBstr, err := sysAllocString(fwRuleNameSystemTCP)
		if err != nil {
			return err
		}
		// INetFwRules::Remove = vtable slot 9 (ignore missing rule error)
		_, _, _ = syscall.SyscallN(comVtbl(rules, 9), rules, nameBstr)
		sysFreeString(nameBstr)

		var rule uintptr
		r1, _, _ := pCoCreateInstance.Call(
			uintptr(unsafe.Pointer(&clsidNetFwRule)),
			0,
			clsctxInprocServer,
			uintptr(unsafe.Pointer(&iidINetFwRule)),
			uintptr(unsafe.Pointer(&rule)),
		)
		if hr := int32(r1); hr < 0 {
			return fmt.Errorf("CoCreateInstance(NetFwRule): HRESULT 0x%08x", uint32(hr))
		}
		if rule == 0 {
			return fmt.Errorf("CoCreateInstance(NetFwRule): nil object")
		}
		defer comRelease(rule)

		if err := fwRulePutBSTR(rule, 8, fwRuleNameSystemTCP, "Name"); err != nil {
			return err
		}
		if err := fwRulePutBSTR(rule, 10, "Allow Kestrel Max TUN local TCP loopback", "Description"); err != nil {
			return err
		}
		if err := fwRulePutBSTR(rule, 12, exePath, "ApplicationName"); err != nil {
			return err
		}
		if err := fwRulePutInt32(rule, 16, netFwIPProtocolTCP, "Protocol"); err != nil {
			return err
		}
		if err := fwRulePutBSTR(rule, 22, "198.18.0.2", "LocalAddresses"); err != nil {
			return err
		}
		if err := fwRulePutBSTR(rule, 24, "198.18.0.3", "RemoteAddresses"); err != nil {
			return err
		}
		if err := fwRulePutInt32(rule, 28, netFwRuleDirIn, "Direction"); err != nil {
			return err
		}
		if err := fwRulePutInt32(rule, 38, netFwProfile2All, "Profiles"); err != nil {
			return err
		}
		if err := fwRulePutInt32(rule, 42, netFwActionAllow, "Action"); err != nil {
			return err
		}
		// INetFwRule::put_Enabled = vtable slot 34 (VARIANT_TRUE = -1)
		r1, _, _ = syscall.SyscallN(comVtbl(rule, 34), rule, uintptr(variantTrue))
		if hr := int32(r1); hr < 0 {
			return fmt.Errorf("INetFwRule::put_Enabled: HRESULT 0x%08x", uint32(hr))
		}
		// INetFwRules::Add = vtable slot 8
		r1, _, _ = syscall.SyscallN(comVtbl(rules, 8), rules, rule)
		if hr := int32(r1); hr < 0 {
			return fmt.Errorf("INetFwRules::Add: HRESULT 0x%08x", uint32(hr))
		}
		return nil
	})
}

func removeSystemTCPFirewallRuleCOM() error {
	return withFwRules(func(rules uintptr) error {
		nameBstr, err := sysAllocString(fwRuleNameSystemTCP)
		if err != nil {
			return err
		}
		defer sysFreeString(nameBstr)
		// INetFwRules::Remove = vtable slot 9
		r1, _, _ := syscall.SyscallN(comVtbl(rules, 9), rules, nameBstr)
		if hr := int32(r1); hr < 0 {
			return fmt.Errorf("INetFwRules::Remove: HRESULT 0x%08x", uint32(hr))
		}
		return nil
	})
}

func probeFirewallCOMReadOnly() (int32, error) {
	var count int32
	err := withFwRules(func(rules uintptr) error {
		// INetFwRules::get_Count = vtable slot 7
		r1, _, _ := syscall.SyscallN(
			comVtbl(rules, 7),
			rules,
			uintptr(unsafe.Pointer(&count)),
		)
		if hr := int32(r1); hr < 0 {
			return fmt.Errorf("INetFwRules::get_Count: HRESULT 0x%08x", uint32(hr))
		}
		return nil
	})
	return count, err
}
