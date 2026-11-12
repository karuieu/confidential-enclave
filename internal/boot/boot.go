//go:build linux

// Package boot does the work of an init system when the enclave runs as the
// only process of the VM: mounts, drivers and the network.
package boot

import (
	"bufio"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	modulesDir = "/lib/modules"
	// Written by the image build: module files in the order they must load.
	moduleOrderFile = modulesDir + "/load-order"

	linkWaitTimeout = 10 * time.Second
	linkPollEvery   = 100 * time.Millisecond
)

// Settings come from the kernel command line, which is part of the launch
// measurement: the host cannot change them without changing the measurement.
type Settings struct {
	Address net.IP
	Gateway net.IP
	// DNS is the resolver for the names of connectors' servers. Its answers
	// are not trusted: the server's certificate decides who is reached.
	DNS net.IP
	// BackendKey is the key the Karui backend signs forwarded requests with.
	BackendKey ed25519.PublicKey
	// Dev marks an image built for a VM without SEV-SNP.
	Dev bool
}

const resolverFile = "/etc/resolv.conf"

var mounts = []struct{ source, target, fstype string }{
	{"proc", "/proc", "proc"},
	{"sysfs", "/sys", "sysfs"},
	{"devtmpfs", "/dev", "devtmpfs"},
}

// The attestation report is requested through configfs.
const configfsDir = "/sys/kernel/config"

func Prepare() (Settings, error) {
	for _, m := range mounts {
		if err := os.MkdirAll(m.target, 0o755); err != nil {
			return Settings{}, fmt.Errorf("create %s: %w", m.target, err)
		}
		if err := unix.Mount(m.source, m.target, m.fstype, 0, ""); err != nil {
			return Settings{}, fmt.Errorf("mount %s: %w", m.target, err)
		}
	}
	if err := loadModules(); err != nil {
		return Settings{}, err
	}
	// The directory exists only once the configfs driver is loaded.
	if err := unix.Mount("configfs", configfsDir, "configfs", 0, ""); err != nil {
		return Settings{}, fmt.Errorf("mount %s: %w", configfsDir, err)
	}
	if err := lockKernel(); err != nil {
		return Settings{}, err
	}
	cmdline, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return Settings{}, fmt.Errorf("read kernel command line: %w", err)
	}
	settings, err := ParseSettings(string(cmdline))
	if err != nil {
		return Settings{}, err
	}
	if err := configureNetwork(settings); err != nil {
		return Settings{}, err
	}
	if err := writeResolver(settings.DNS); err != nil {
		return Settings{}, err
	}
	return settings, nil
}

// lockKernel closes the ways to put new code into the running kernel. The
// image carries every driver it needs, so anything loaded later would come
// from outside the measurement.
func lockKernel() error {
	for _, sysctl := range []string{
		"/proc/sys/kernel/modules_disabled",
		"/proc/sys/kernel/kexec_load_disabled",
	} {
		if err := os.WriteFile(sysctl, []byte("1"), 0); err != nil {
			return fmt.Errorf("lock kernel: %w", err)
		}
	}
	return nil
}

func ParseSettings(cmdline string) (Settings, error) {
	var settings Settings
	for _, field := range strings.Fields(cmdline) {
		key, value, _ := strings.Cut(field, "=")
		switch key {
		case "karui.ip":
			settings.Address = net.ParseIP(value).To4()
		case "karui.gw":
			settings.Gateway = net.ParseIP(value).To4()
		case "karui.dns":
			settings.DNS = net.ParseIP(value).To4()
		case "karui.backend":
			settings.BackendKey, _ = hex.DecodeString(value)
		case "karui.dev":
			settings.Dev = true
		}
	}
	if settings.Address == nil || settings.Gateway == nil || settings.DNS == nil {
		return Settings{}, errors.New("kernel command line needs karui.ip, karui.gw and karui.dns as IPv4 addresses")
	}
	if len(settings.BackendKey) != ed25519.PublicKeySize {
		return Settings{}, errors.New("kernel command line needs karui.backend as a hex Ed25519 public key")
	}
	return settings, nil
}

// writeResolver names the DNS server for Go's resolver; the image has no /etc.
func writeResolver(dns net.IP) error {
	if err := os.MkdirAll(filepath.Dir(resolverFile), 0o755); err != nil {
		return fmt.Errorf("write resolver: %w", err)
	}
	if err := os.WriteFile(resolverFile, []byte("nameserver "+dns.String()+"\n"), 0o644); err != nil {
		return fmt.Errorf("write resolver: %w", err)
	}
	return nil
}

func loadModules() error {
	order, err := os.Open(moduleOrderFile)
	if err != nil {
		return fmt.Errorf("open module order: %w", err)
	}
	defer order.Close()
	lines := bufio.NewScanner(order)
	for lines.Scan() {
		if err := loadModule(filepath.Join(modulesDir, lines.Text())); err != nil {
			return err
		}
	}
	return lines.Err()
}

func loadModule(path string) error {
	module, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open module: %w", err)
	}
	defer module.Close()
	err = unix.FinitModule(int(module.Fd()), "", 0)
	// ENODEV: the driver's device is absent, as sev-guest is in a dev VM.
	// Whatever needs the device fails later with its own error.
	if err != nil && !errors.Is(err, unix.EEXIST) && !errors.Is(err, unix.ENODEV) {
		return fmt.Errorf("load module %s: %w", path, err)
	}
	return nil
}

func configureNetwork(settings Settings) error {
	link, err := waitForLink()
	if err != nil {
		return err
	}
	hostMask := net.CIDRMask(32, 32)
	address := &netlink.Addr{IPNet: &net.IPNet{IP: settings.Address, Mask: hostMask}}
	if err := netlink.AddrAdd(link, address); err != nil {
		return fmt.Errorf("assign address: %w", err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring link up: %w", err)
	}
	// The address is a /32, so the gateway is outside it and has to be
	// declared reachable on the link before it can carry the default route.
	gateway := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       &net.IPNet{IP: settings.Gateway, Mask: hostMask},
		Scope:     netlink.SCOPE_LINK,
	}
	if err := netlink.RouteAdd(gateway); err != nil {
		return fmt.Errorf("add gateway route: %w", err)
	}
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Gw: settings.Gateway}); err != nil {
		return fmt.Errorf("add default route: %w", err)
	}
	return nil
}

// waitForLink returns the VM's network card, which shows up a moment after
// its driver loads.
func waitForLink() (netlink.Link, error) {
	deadline := time.Now().Add(linkWaitTimeout)
	for {
		links, err := netlink.LinkList()
		if err != nil {
			return nil, fmt.Errorf("list links: %w", err)
		}
		for _, link := range links {
			if link.Attrs().Flags&net.FlagLoopback == 0 {
				return link, nil
			}
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("no network card appeared; PCI devices: %s", strings.Join(pciDevices(), " "))
		}
		time.Sleep(linkPollEvery)
	}
}

// pciDevices lists what the VM has as vendor:device/class, to tell which
// driver the image is missing.
func pciDevices() []string {
	paths, _ := filepath.Glob("/sys/bus/pci/devices/*")
	devices := make([]string, 0, len(paths))
	for _, path := range paths {
		devices = append(devices, fmt.Sprintf("%s:%s/%s",
			readHexID(path+"/vendor"), readHexID(path+"/device"), readHexID(path+"/class")))
	}
	return devices
}

func readHexID(path string) string {
	raw, _ := os.ReadFile(path)
	return strings.TrimPrefix(strings.TrimSpace(string(raw)), "0x")
}
