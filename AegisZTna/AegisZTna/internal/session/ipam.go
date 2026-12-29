package session

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
)

var (
	ErrPoolExhausted = errors.New("virtual IP pool exhausted")
	ErrInvalidIPNet  = errors.New("invalid virtual IP network CIDR")
	ErrIPOutOfRange  = errors.New("ip address does not belong to pool")
	ErrIPNotAssigned = errors.New("ip address is not currently assigned")
)

// IPAllocator manages dynamic virtual IP assignments from a configured CIDR subnet.
type IPAllocator struct {
	mu        sync.Mutex
	subnet    *net.IPNet
	gatewayIP net.IP
	allocated map[string]bool // key: IP.String()
	startUint uint32
	endUint   uint32
	capacity  int
}

// NewIPAllocator initializes an IPAllocator for the specified CIDR block.
// The first usable host address is reserved for the gateway (e.g. 10.8.0.1).
func NewIPAllocator(cidr string) (*IPAllocator, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil || ipnet.IP.To4() == nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidIPNet, err)
	}

	ip4 := ipnet.IP.To4()
	mask := ipnet.Mask
	if len(mask) != 4 {
		return nil, ErrInvalidIPNet
	}

	networkUint := binary.BigEndian.Uint32(ip4)
	maskUint := binary.BigEndian.Uint32(mask)
	broadcastUint := networkUint | (^maskUint)

	// Usable range: networkUint+1 to broadcastUint-1
	if broadcastUint <= networkUint+2 {
		return nil, fmt.Errorf("%w: subnet too small for allocation", ErrInvalidIPNet)
	}

	gatewayUint := networkUint + 1
	startUint := networkUint + 2 // Client allocations start after gateway
	endUint := broadcastUint - 1

	gatewayIP := make(net.IP, 4)
	binary.BigEndian.PutUint32(gatewayIP, gatewayUint)

	capacity := int(endUint - startUint + 1)

	return &IPAllocator{
		subnet:    ipnet,
		gatewayIP: gatewayIP,
		allocated: make(map[string]bool),
		startUint: startUint,
		endUint:   endUint,
		capacity:  capacity,
	}, nil
}

// GatewayIP returns the reserved gateway IP address for this virtual network.
func (a *IPAllocator) GatewayIP() net.IP {
	ip := make(net.IP, 4)
	copy(ip, a.gatewayIP)
	return ip
}

// Subnet returns the configured IP network.
func (a *IPAllocator) Subnet() *net.IPNet {
	return a.subnet
}

// Capacity returns the total number of assignable client IPs.
func (a *IPAllocator) Capacity() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.capacity
}

// Available returns the count of remaining unassigned client IPs.
func (a *IPAllocator) Available() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.capacity - len(a.allocated)
}

// Allocate leases the next available virtual IP address.
func (a *IPAllocator) Allocate() (net.IP, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if len(a.allocated) >= a.capacity {
		return nil, ErrPoolExhausted
	}

	// Find the first unallocated IP
	for cur := a.startUint; cur <= a.endUint; cur++ {
		candidate := make(net.IP, 4)
		binary.BigEndian.PutUint32(candidate, cur)
		key := candidate.String()

		if !a.allocated[key] {
			a.allocated[key] = true
			return candidate, nil
		}
	}

	return nil, ErrPoolExhausted
}

// Release reclaims a leased virtual IP back into the available pool.
func (a *IPAllocator) Release(ip net.IP) error {
	if ip == nil {
		return errors.New("nil ip address")
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return ErrInvalidIPNet
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	key := ip4.String()
	if !a.allocated[key] {
		return ErrIPNotAssigned
	}

	delete(a.allocated, key)
	return nil
}

// IsAllocated checks if a specific IP address is currently leased.
func (a *IPAllocator) IsAllocated(ip net.IP) bool {
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	return a.allocated[ip4.String()]
}
