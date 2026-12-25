//go:build windows

package wintun

import (
	"fmt"
	"runtime"
	"slices"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wmiDNSNamespace   = `root\Microsoft\Windows\DNS`
	wmiNRPTRuleClass  = "PS_DnsClientNrptRule"
	wmiNRPTPolicyCls  = "PS_DnsClientNrptPolicy"
	nrptSyncNamespace = ".kestrel-nrpt-sync.invalid"
)

var (
	// CLSID_WbemLocator: {4590f811-1d3a-11d0-891f-00aa004b2e24}
	clsidWbemLocator = windows.GUID{
		Data1: 0x4590f811, Data2: 0x1d3a, Data3: 0x11d0,
		Data4: [8]byte{0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24},
	}
	// IID_IWbemLocator: {dc12a687-737f-11cf-884d-00aa004b2e24}
	iidIWbemLocator = windows.GUID{
		Data1: 0xdc12a687, Data2: 0x737f, Data3: 0x11cf,
		Data4: [8]byte{0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24},
	}
	// IID_IWbemClassObject: {dc12a681-737f-11cf-884d-00aa004b2e24}
	iidIWbemClassObject = windows.GUID{
		Data1: 0xdc12a681, Data2: 0x737f, Data3: 0x11cf,
		Data4: [8]byte{0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24},
	}
)

type nrptRuleInfo struct {
	Name        string
	Comment     string
	Namespace   []string
	NameServers []string
}

func isKestrelNRPTRule(r nrptRuleInfo) bool {
	if r.Comment == nrptRuleComment || r.Comment == nrptSyncComment {
		return true
	}
	return slices.Contains(r.Namespace, ".") && slices.Contains(r.NameServers, tunIPv4DNS)
}

func withWmiDNSServices(fn func(svc uintptr) error) error {
	return withCOM(func() error {
		var loc uintptr
		r1, _, _ := pCoCreateInstance.Call(
			uintptr(unsafe.Pointer(&clsidWbemLocator)),
			0,
			clsctxInprocServer,
			uintptr(unsafe.Pointer(&iidIWbemLocator)),
			uintptr(unsafe.Pointer(&loc)),
		)
		if hr := int32(r1); hr < 0 {
			return fmt.Errorf("CoCreateInstance(WbemLocator): HRESULT 0x%08x", uint32(hr))
		}
		if loc == 0 {
			return fmt.Errorf("CoCreateInstance(WbemLocator): nil object")
		}
		defer comRelease(loc)

		nsBstr, err := sysAllocString(wmiDNSNamespace)
		if err != nil {
			return err
		}
		defer sysFreeString(nsBstr)

		var svc uintptr
		// IWbemLocator::ConnectServer = vtable slot 3
		r1, _, _ = syscall.SyscallN(
			comVtbl(loc, 3),
			loc,
			nsBstr,
			0, 0, 0, 0, 0, 0,
			uintptr(unsafe.Pointer(&svc)),
		)
		if hr := int32(r1); hr < 0 {
			return fmt.Errorf("IWbemLocator::ConnectServer(%s): HRESULT 0x%08x", wmiDNSNamespace, uint32(hr))
		}
		if svc == 0 {
			return fmt.Errorf("IWbemLocator::ConnectServer(%s): nil service", wmiDNSNamespace)
		}
		defer comRelease(svc)

		r1, _, _ = pCoSetProxyBlanket.Call(
			svc,
			rpcCAuthnWinNT,
			rpcCAuthzNone,
			0,
			rpcCAuthnLevelCall,
			rpcCImpLevelImpersonate,
			0,
			eoacNone,
		)
		if hr := int32(r1); hr < 0 {
			return fmt.Errorf("CoSetProxyBlanket: HRESULT 0x%08x", uint32(hr))
		}
		return fn(svc)
	})
}

func wbemGetProp(obj uintptr, name string) (comVariant, error) {
	if obj == 0 {
		return comVariant{}, fmt.Errorf("IWbemClassObject::Get(%s): nil object", name)
	}
	u16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return comVariant{}, err
	}
	var v comVariant
	// IWbemClassObject::Get = vtable slot 4
	r1, _, _ := syscall.SyscallN(
		comVtbl(obj, 4),
		obj,
		uintptr(unsafe.Pointer(u16)),
		0,
		uintptr(unsafe.Pointer(&v)),
		0,
		0,
	)
	runtime.KeepAlive(u16)
	if hr := int32(r1); hr < 0 {
		return comVariant{}, fmt.Errorf("IWbemClassObject::Get(%s): HRESULT 0x%08x", name, uint32(hr))
	}
	return v, nil
}

func wbemPutProp(obj uintptr, name string, v *comVariant) error {
	if obj == 0 {
		return fmt.Errorf("IWbemClassObject::Put(%s): nil object", name)
	}
	u16, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	// IWbemClassObject::Put = vtable slot 5
	r1, _, _ := syscall.SyscallN(
		comVtbl(obj, 5),
		obj,
		uintptr(unsafe.Pointer(u16)),
		0,
		uintptr(unsafe.Pointer(v)),
		0,
	)
	runtime.KeepAlive(u16)
	if hr := int32(r1); hr < 0 {
		return fmt.Errorf("IWbemClassObject::Put(%s): HRESULT 0x%08x", name, uint32(hr))
	}
	return nil
}

func wbemSpawnMethodInput(svc uintptr, className, methodName string) (uintptr, error) {
	if svc == 0 {
		return 0, fmt.Errorf("wbemSpawnMethodInput(%s.%s): nil service", className, methodName)
	}
	clsBstr, err := sysAllocString(className)
	if err != nil {
		return 0, err
	}
	defer sysFreeString(clsBstr)

	var clsObj uintptr
	// IWbemServices::GetObject = vtable slot 6
	r1, _, _ := syscall.SyscallN(
		comVtbl(svc, 6),
		svc,
		clsBstr,
		0,
		0,
		uintptr(unsafe.Pointer(&clsObj)),
		0,
	)
	if hr := int32(r1); hr < 0 {
		return 0, fmt.Errorf("IWbemServices::GetObject(%s): HRESULT 0x%08x", className, uint32(hr))
	}
	if clsObj == 0 {
		return 0, fmt.Errorf("IWbemServices::GetObject(%s): nil class object", className)
	}
	defer comRelease(clsObj)

	methodU16, err := syscall.UTF16PtrFromString(methodName)
	if err != nil {
		return 0, err
	}
	var inSig uintptr
	// IWbemClassObject::GetMethod = vtable slot 19
	r1, _, _ = syscall.SyscallN(
		comVtbl(clsObj, 19),
		clsObj,
		uintptr(unsafe.Pointer(methodU16)),
		0,
		uintptr(unsafe.Pointer(&inSig)),
		0,
	)
	runtime.KeepAlive(methodU16)
	if hr := int32(r1); hr < 0 {
		return 0, fmt.Errorf("IWbemClassObject::GetMethod(%s.%s): HRESULT 0x%08x", className, methodName, uint32(hr))
	}
	if inSig == 0 {
		return 0, nil
	}
	defer comRelease(inSig)

	var inInst uintptr
	// IWbemClassObject::SpawnInstance = vtable slot 15
	r1, _, _ = syscall.SyscallN(
		comVtbl(inSig, 15),
		inSig,
		0,
		uintptr(unsafe.Pointer(&inInst)),
	)
	if hr := int32(r1); hr < 0 {
		return 0, fmt.Errorf("IWbemClassObject::SpawnInstance(%s.%s): HRESULT 0x%08x", className, methodName, uint32(hr))
	}
	if inInst == 0 {
		return 0, fmt.Errorf("IWbemClassObject::SpawnInstance(%s.%s): nil instance", className, methodName)
	}
	return inInst, nil
}

func wbemExecMethod(svc uintptr, className, methodName string, inParams uintptr) (uintptr, error) {
	if svc == 0 {
		return 0, fmt.Errorf("IWbemServices::ExecMethod(%s.%s): nil service", className, methodName)
	}
	clsBstr, err := sysAllocString(className)
	if err != nil {
		return 0, err
	}
	defer sysFreeString(clsBstr)
	mBstr, err := sysAllocString(methodName)
	if err != nil {
		return 0, err
	}
	defer sysFreeString(mBstr)

	var outParams uintptr
	// IWbemServices::ExecMethod = vtable slot 24
	r1, _, _ := syscall.SyscallN(
		comVtbl(svc, 24),
		svc,
		clsBstr,
		mBstr,
		0,
		0,
		inParams,
		uintptr(unsafe.Pointer(&outParams)),
		0,
	)
	if hr := int32(r1); hr < 0 {
		return 0, fmt.Errorf("IWbemServices::ExecMethod(%s.%s): HRESULT 0x%08x", className, methodName, uint32(hr))
	}
	return outParams, nil
}

func wbemCheckReturnValue(outParams uintptr, label string) error {
	if outParams == 0 {
		return nil
	}
	rv, err := wbemGetProp(outParams, "ReturnValue")
	if err != nil {
		return err
	}
	defer variantClear(&rv)
	if code, ok := variantReadUint32(&rv); ok && code != 0 {
		return fmt.Errorf("%s failed: ReturnValue=%d", label, code)
	}
	return nil
}

func wmiListNRPTRules(svc uintptr) ([]nrptRuleInfo, error) {
	inParams, err := wbemSpawnMethodInput(svc, wmiNRPTRuleClass, "Get")
	if err != nil {
		return nil, err
	}
	defer comRelease(inParams)
	outParams, err := wbemExecMethod(svc, wmiNRPTRuleClass, "Get", inParams)
	if err != nil {
		return nil, err
	}
	defer comRelease(outParams)

	if err := wbemCheckReturnValue(outParams, "PS_DnsClientNrptRule.Get"); err != nil {
		return nil, err
	}
	if outParams == 0 {
		return nil, nil
	}
	vOut, err := wbemGetProp(outParams, "cmdletOutput")
	if err != nil {
		return nil, err
	}
	defer variantClear(&vOut)

	objs, err := variantReadWbemObjects(&vOut, &iidIWbemClassObject)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, o := range objs {
			comRelease(o)
		}
	}()

	rules := make([]nrptRuleInfo, 0, len(objs))
	for _, o := range objs {
		var r nrptRuleInfo
		if v, e := wbemGetProp(o, "Name"); e == nil {
			r.Name = variantReadString(&v)
			variantClear(&v)
		}
		if v, e := wbemGetProp(o, "Comment"); e == nil {
			r.Comment = variantReadString(&v)
			variantClear(&v)
		}
		if v, e := wbemGetProp(o, "Namespace"); e == nil {
			r.Namespace = variantReadStringSlice(&v)
			variantClear(&v)
		}
		if v, e := wbemGetProp(o, "NameServers"); e == nil {
			r.NameServers = variantReadStringSlice(&v)
			variantClear(&v)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func wmiRemoveNRPTRule(svc uintptr, name string) error {
	if name == "" {
		return nil
	}
	inParams, err := wbemSpawnMethodInput(svc, wmiNRPTRuleClass, "Remove")
	if err != nil {
		return err
	}
	defer comRelease(inParams)

	vName, err := makeVariantBSTR(name)
	if err != nil {
		return err
	}
	defer variantClear(&vName)
	if err := wbemPutProp(inParams, "Name", &vName); err != nil {
		return err
	}
	vForce := makeVariantBool(true)
	if err := wbemPutProp(inParams, "Force", &vForce); err != nil {
		return err
	}

	outParams, err := wbemExecMethod(svc, wmiNRPTRuleClass, "Remove", inParams)
	if err != nil {
		return err
	}
	defer comRelease(outParams)
	return wbemCheckReturnValue(outParams, "PS_DnsClientNrptRule.Remove")
}

func wmiAddNRPTRule(svc uintptr, namespace, dnsServer, comment string, passThru bool) (string, error) {
	inParams, err := wbemSpawnMethodInput(svc, wmiNRPTRuleClass, "Add")
	if err != nil {
		return "", err
	}
	defer comRelease(inParams)

	vNS, err := makeVariantStringArray([]string{namespace})
	if err != nil {
		return "", err
	}
	defer variantClear(&vNS)
	if err := wbemPutProp(inParams, "Namespace", &vNS); err != nil {
		return "", err
	}

	vServers, err := makeVariantStringArray([]string{dnsServer})
	if err != nil {
		return "", err
	}
	defer variantClear(&vServers)
	if err := wbemPutProp(inParams, "NameServers", &vServers); err != nil {
		return "", err
	}

	vComment, err := makeVariantBSTR(comment)
	if err != nil {
		return "", err
	}
	defer variantClear(&vComment)
	if err := wbemPutProp(inParams, "Comment", &vComment); err != nil {
		return "", err
	}

	if passThru {
		vPT := makeVariantBool(true)
		if err := wbemPutProp(inParams, "PassThru", &vPT); err != nil {
			return "", err
		}
	}

	outParams, err := wbemExecMethod(svc, wmiNRPTRuleClass, "Add", inParams)
	if err != nil {
		return "", err
	}
	defer comRelease(outParams)

	if err := wbemCheckReturnValue(outParams, "PS_DnsClientNrptRule.Add"); err != nil {
		return "", err
	}
	if !passThru || outParams == 0 {
		return "", nil
	}
	vOut, err := wbemGetProp(outParams, "cmdletOutput")
	if err != nil {
		return "", err
	}
	defer variantClear(&vOut)

	objs, err := variantReadWbemObjects(&vOut, &iidIWbemClassObject)
	if err != nil {
		return "", err
	}
	defer func() {
		for _, o := range objs {
			comRelease(o)
		}
	}()
	if len(objs) == 0 {
		return "", nil
	}
	vName, err := wbemGetProp(objs[0], "Name")
	if err != nil {
		return "", err
	}
	defer variantClear(&vName)
	return variantReadString(&vName), nil
}

func wmiListNRPTPolicies(svc uintptr) (int, bool, error) {
	inParams, err := wbemSpawnMethodInput(svc, wmiNRPTPolicyCls, "Get")
	if err != nil {
		return 0, false, err
	}
	defer comRelease(inParams)
	outParams, err := wbemExecMethod(svc, wmiNRPTPolicyCls, "Get", inParams)
	if err != nil {
		return 0, false, err
	}
	defer comRelease(outParams)

	if err := wbemCheckReturnValue(outParams, "PS_DnsClientNrptPolicy.Get"); err != nil {
		return 0, false, err
	}
	if outParams == 0 {
		return 0, false, nil
	}
	vOut, err := wbemGetProp(outParams, "cmdletOutput")
	if err != nil {
		return 0, false, err
	}
	defer variantClear(&vOut)

	objs, err := variantReadWbemObjects(&vOut, &iidIWbemClassObject)
	if err != nil {
		return 0, false, err
	}
	defer func() {
		for _, o := range objs {
			comRelease(o)
		}
	}()

	hasGhost := false
	for _, o := range objs {
		var ns string
		var servers []string
		if v, e := wbemGetProp(o, "Namespace"); e == nil {
			ns = variantReadString(&v)
			variantClear(&v)
		}
		if v, e := wbemGetProp(o, "NameServers"); e == nil {
			servers = variantReadStringSlice(&v)
			variantClear(&v)
		}
		if ns == "." && slices.Contains(servers, tunIPv4DNS) {
			hasGhost = true
		}
	}
	return len(objs), hasGhost, nil
}

func wmiHasGhostNRPTPolicy(svc uintptr) (bool, error) {
	_, ghost, err := wmiListNRPTPolicies(svc)
	return ghost, err
}

func applyNRPTPolicyWMI(cleanDNS string) error {
	return withWmiDNSServices(func(svc uintptr) error {
		rules, err := wmiListNRPTRules(svc)
		if err == nil {
			for _, r := range rules {
				if isKestrelNRPTRule(r) {
					_ = wmiRemoveNRPTRule(svc, r.Name)
				}
			}
		}
		_, err = wmiAddNRPTRule(svc, ".", cleanDNS, nrptRuleComment, false)
		return err
	})
}

func removeNRPTPolicyWMI() error {
	return withWmiDNSServices(func(svc uintptr) error {
		rules, err := wmiListNRPTRules(svc)
		if err != nil {
			return err
		}
		for _, r := range rules {
			if isKestrelNRPTRule(r) {
				_ = wmiRemoveNRPTRule(svc, r.Name)
			}
		}
		ghost, gerr := wmiHasGhostNRPTPolicy(svc)
		if gerr == nil && ghost {
			syncName, serr := wmiAddNRPTRule(svc, nrptSyncNamespace, "127.0.0.1", nrptSyncComment, true)
			if serr == nil && syncName != "" {
				_ = wmiRemoveNRPTRule(svc, syncName)
			}
		}
		return nil
	})
}

func probeNRPTWMIReadOnly() (ruleCount int, policyCount int, err error) {
	err = withWmiDNSServices(func(svc uintptr) error {
		rules, rerr := wmiListNRPTRules(svc)
		if rerr != nil {
			return rerr
		}
		ruleCount = len(rules)
		pCount, _, perr := wmiListNRPTPolicies(svc)
		if perr != nil {
			return perr
		}
		policyCount = pCount
		return nil
	})
	return ruleCount, policyCount, err
}
