// Package registry wires every built-in DNSGod module into a core.Registry.
package registry

import (
	"fmt"

	"github.com/grubberdubber/dnsgod/internal/core"

	assessAmplification "github.com/grubberdubber/dnsgod/modules/assessment/amplification"
	assessCAA "github.com/grubberdubber/dnsgod/modules/assessment/caa"
	assessCache "github.com/grubberdubber/dnsgod/modules/assessment/cache_security"
	assessCacheSnoop "github.com/grubberdubber/dnsgod/modules/assessment/cache_snoop"
	assessCNAMEChain "github.com/grubberdubber/dnsgod/modules/assessment/cname_chain"
	assessDANE "github.com/grubberdubber/dnsgod/modules/assessment/dane"
	assessDelegation "github.com/grubberdubber/dnsgod/modules/assessment/delegation"
	assessDKIM "github.com/grubberdubber/dnsgod/modules/assessment/dkim"
	assessDNSSECHygiene "github.com/grubberdubber/dnsgod/modules/assessment/dnssec_hygiene"
	assessMail "github.com/grubberdubber/dnsgod/modules/assessment/mail"
	assessRebinding "github.com/grubberdubber/dnsgod/modules/assessment/rebinding"
	assessRegistrar "github.com/grubberdubber/dnsgod/modules/assessment/registrar"
	assessResolverBench "github.com/grubberdubber/dnsgod/modules/assessment/resolver_bench"
	assessSOAHygiene "github.com/grubberdubber/dnsgod/modules/assessment/soa_hygiene"
	assessSPFChain "github.com/grubberdubber/dnsgod/modules/assessment/spf_chain"
	assessSpoofing "github.com/grubberdubber/dnsgod/modules/assessment/spoofing"
	assessTakeover "github.com/grubberdubber/dnsgod/modules/assessment/takeover"
	assessZoneTransfer "github.com/grubberdubber/dnsgod/modules/assessment/zone_transfer"
	attackCachePoison "github.com/grubberdubber/dnsgod/modules/attacks/cache_poison"
	attackDNSTunnel "github.com/grubberdubber/dnsgod/modules/attacks/dns_tunnel"
	attackDNSUpdate "github.com/grubberdubber/dnsgod/modules/attacks/dynamic_update"
	attackMITM "github.com/grubberdubber/dnsgod/modules/attacks/mitm_dns"
	attackRebinding "github.com/grubberdubber/dnsgod/modules/attacks/rebinding"
	attackSpoofingSim "github.com/grubberdubber/dnsgod/modules/attacks/spoofing_sim"
	enumActive "github.com/grubberdubber/dnsgod/modules/enumeration/active"
	enumBruteforce "github.com/grubberdubber/dnsgod/modules/enumeration/bruteforce"
	enumDNSSD "github.com/grubberdubber/dnsgod/modules/enumeration/dnssd"
	enumHygiene "github.com/grubberdubber/dnsgod/modules/enumeration/hygiene"
	enumNSEC3 "github.com/grubberdubber/dnsgod/modules/enumeration/nsec3"
	enumPassive "github.com/grubberdubber/dnsgod/modules/enumeration/passive"
	enumPassiveSources "github.com/grubberdubber/dnsgod/modules/enumeration/passivesources"
	enumPermutation "github.com/grubberdubber/dnsgod/modules/enumeration/permutation"
	enumRecords "github.com/grubberdubber/dnsgod/modules/enumeration/records"
	enumReverse "github.com/grubberdubber/dnsgod/modules/enumeration/reverse"
	enumSRV "github.com/grubberdubber/dnsgod/modules/enumeration/srv"
	enumWildcard "github.com/grubberdubber/dnsgod/modules/enumeration/wildcard"
	intelASN "github.com/grubberdubber/dnsgod/modules/intelligence/asn"
	intelCertificates "github.com/grubberdubber/dnsgod/modules/intelligence/certificates"
	intelCloud "github.com/grubberdubber/dnsgod/modules/intelligence/cloud"
	intelInfrastructure "github.com/grubberdubber/dnsgod/modules/intelligence/infrastructure"
	intelTyposquat "github.com/grubberdubber/dnsgod/modules/intelligence/typosquat"
	protoDNS "github.com/grubberdubber/dnsgod/modules/protocol/dns"
	protoDNSSEC "github.com/grubberdubber/dnsgod/modules/protocol/dnssec"
	protoDoH "github.com/grubberdubber/dnsgod/modules/protocol/doh"
	protoDoQ "github.com/grubberdubber/dnsgod/modules/protocol/doq"
	protoDoT "github.com/grubberdubber/dnsgod/modules/protocol/dot"
	protoEDNS "github.com/grubberdubber/dnsgod/modules/protocol/edns"
	protoHTTPS "github.com/grubberdubber/dnsgod/modules/protocol/https"
	protoLLMNR "github.com/grubberdubber/dnsgod/modules/protocol/llmnr"
	protoMDNS "github.com/grubberdubber/dnsgod/modules/protocol/mdns"
	protoNAT64 "github.com/grubberdubber/dnsgod/modules/protocol/nat64"
	protoNBTNS "github.com/grubberdubber/dnsgod/modules/protocol/nbtns"
	protoServerFP "github.com/grubberdubber/dnsgod/modules/protocol/server_fingerprint"
)

// New builds a Registry with every built-in module registered.
func New() (*core.Registry, error) {
	r := core.NewRegistry()
	mods := []core.Module{
		enumActive.New(),
		enumBruteforce.New(),
		enumDNSSD.New(),
		enumHygiene.New(),
		enumNSEC3.New(),
		enumPassive.New(),
		enumPassiveSources.New(),
		enumPermutation.New(),
		enumRecords.New(),
		enumReverse.New(),
		enumSRV.New(),
		enumWildcard.New(),
		protoDNS.New(),
		protoDNSSEC.New(),
		protoDoH.New(),
		protoDoT.New(),
		protoDoQ.New(),
		protoEDNS.New(),
		protoHTTPS.New(),
		protoLLMNR.New(),
		protoNBTNS.New(),
		protoServerFP.New(),
		protoMDNS.New(),
		protoNAT64.New(),
		assessZoneTransfer.New(),
		assessAmplification.New(),
		assessCAA.New(),
		assessCache.New(),
		assessCNAMEChain.New(),
		assessDANE.New(),
		assessDelegation.New(),
		assessMail.New(),
		assessRebinding.New(),
		assessCacheSnoop.New(),
		assessDKIM.New(),
		assessDNSSECHygiene.New(),
		assessResolverBench.New(),
		assessSOAHygiene.New(),
		assessSPFChain.New(),
		assessRegistrar.New(),
		assessSpoofing.New(),
		assessTakeover.New(),
		attackMITM.New(),
		attackSpoofingSim.New(),
		attackCachePoison.New(),
		attackRebinding.New(),
		attackDNSTunnel.New(),
		attackDNSUpdate.New(),
		intelASN.New(),
		intelCertificates.New(),
		intelCloud.New(),
		intelInfrastructure.New(),
		intelTyposquat.New(),
	}
	for _, m := range mods {
		if err := r.Register(m); err != nil {
			return nil, fmt.Errorf("registry: %w", err)
		}
	}
	return r, nil
}
