package preflight

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/rformer/fair-app/internal/scanner"
	"github.com/rformer/fair-app/internal/scanner/kube"
)

// Sizing are the sizing guide's minimums capacity checks against. The
// sizing guide itself (docs/install/sizing.md) is written with the
// documentation (T-31); until then this table is its source, and the guide
// must state the same numbers.
var Sizing = struct {
	// RequestShare is the largest share of the schedulable nodes'
	// allocatable CPU and memory the release's requests may take (the rest
	// is headroom for rollouts, the cluster's own pods and growth).
	RequestShare float64
	// MinAuditQuota is the smallest audit storage quota (bytes).
	MinAuditQuota float64
	// DatabaseBeyondAudit is what the bundled database's volume needs above
	// the audit quota (bytes): the risk data, indexes and WAL.
	DatabaseBeyondAudit float64
}{RequestShare: 0.8, MinAuditQuota: 10 << 30, DatabaseBeyondAudit: 20 << 30}

type capNode struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Spec struct {
		Unschedulable bool `json:"unschedulable"`
		Taints        []struct {
			Effect string `json:"effect"`
		} `json:"taints"`
	} `json:"spec"`
	Status struct {
		Allocatable map[string]string `json:"allocatable"`
		Conditions  []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

func (n capNode) schedulable() bool {
	if n.Spec.Unschedulable {
		return false
	}
	for _, t := range n.Spec.Taints {
		if t.Effect == "NoSchedule" || t.Effect == "NoExecute" {
			return false
		}
	}
	for _, c := range n.Status.Conditions {
		if c.Type == "Ready" {
			return c.Status == "True"
		}
	}
	return false
}

// runCapacity: the release's CPU and memory requests fit within the sizing
// guide's share of the schedulable nodes' allocatable resources; every
// storage class the release's volumes name (or the default, for those that
// name none) exists; the audit storage quota is at least the guide's
// minimum, and the bundled database's volume holds the quota and the rest
// of the data. A brought database's volume is not visible to a client: the
// sizing guide states its size.
func runCapacity(ctx context.Context, in Input) (scanner.Result, error) {
	var res scanner.Result
	c := capacityCheck
	if in.Deps == nil {
		return res, errNoDeps
	}
	objs, _, err := in.Reader.List(ctx, kube.Nodes, "")
	if err != nil {
		return res, err
	}
	nodes, err := decodeAll[capNode](objs)
	if err != nil {
		return res, err
	}
	var cpu, mem float64
	var sched []string
	for _, n := range nodes {
		if !n.schedulable() {
			continue
		}
		sched = append(sched, n.Metadata.Name)
		qc, errC := parseQuantity(n.Status.Allocatable["cpu"])
		qm, errM := parseQuantity(n.Status.Allocatable["memory"])
		if errC != nil || errM != nil {
			res.Findings = append(res.Findings, finding(c, "high", "node/"+n.Metadata.Name, map[string]any{"node": n.Metadata.Name,
				"problems": []string{"the node reports no allocatable CPU or memory"}}))
			continue
		}
		cpu, mem = cpu+qc, mem+qm
	}
	needCPU, needMem := releaseRequests(in.Release, len(sched))
	if len(sched) == 0 {
		res.Findings = append(res.Findings, finding(c, "high", "cluster/nodes", map[string]any{"problems": []string{"no schedulable Ready node"}}))
	} else {
		for _, r := range []struct {
			subject, unit string
			need, have    float64
		}{{"cluster/cpu", "cores", needCPU, cpu}, {"cluster/memory", "bytes", needMem, mem}} {
			detail := map[string]any{"requested": round(r.need), "allocatable": round(r.have), "unit": r.unit, "share": Sizing.RequestShare, "nodes": len(sched)}
			if r.need > r.have*Sizing.RequestShare {
				detail["problems"] = []string{fmt.Sprintf("the release requests more than %.0f%% of the schedulable nodes' allocatable %s", Sizing.RequestShare*100, r.unit)}
				res.Findings = append(res.Findings, finding(c, "high", r.subject, detail))
			} else {
				res.Observations = append(res.Observations, observation(c, r.subject, "verified", detail))
			}
		}
	}

	// Storage classes.
	scObjs, _, err := in.Reader.List(ctx, kube.StorageClasses, "")
	if err != nil {
		return res, err
	}
	classes, def := map[string]bool{}, ""
	for _, o := range scObjs {
		classes[o.Metadata.Name] = true
		if o.Metadata.Annotations["storageclass.kubernetes.io/is-default-class"] == "true" {
			def = o.Metadata.Name
		}
	}
	for _, claim := range releaseClaims(in.Release) {
		subject := "storageclass/" + claim.class
		switch {
		case claim.class == "" && def == "":
			res.Findings = append(res.Findings, finding(c, "high", "storageclass/(default)", map[string]any{"claims": claim.by,
				"problems": []string{"volumes name no storage class and the cluster has no default"}}))
		case claim.class == "":
		case !classes[claim.class]:
			res.Findings = append(res.Findings, finding(c, "high", subject, map[string]any{"claims": claim.by,
				"problems": []string{"the storage class does not exist"}}))
		}
	}

	// The audit quota and the bundled database.
	quota := float64(in.Deps.AuditQuota)
	if quota == 0 {
		quota = releaseAuditQuota(in.Release)
	}
	if quota > 0 {
		d := map[string]any{"quota_bytes": round(quota), "minimum_bytes": round(Sizing.MinAuditQuota)}
		if quota < Sizing.MinAuditQuota {
			d["problems"] = []string{"the audit storage quota is below the sizing guide's minimum"}
			res.Findings = append(res.Findings, finding(c, "medium", "audit/quota", d))
		} else {
			res.Observations = append(res.Observations, observation(c, "audit/quota", "verified", d))
		}
	}
	for _, o := range in.Release {
		if o["kind"] != "Cluster" || !strings.HasPrefix(str(o, "apiVersion"), "postgresql.cnpg.io/") {
			continue
		}
		size, err := parseQuantity(str(o, "spec", "storage", "size"))
		if err != nil {
			continue
		}
		need := quota + Sizing.DatabaseBeyondAudit
		subject := "database/" + str(o, "metadata", "namespace") + "/" + str(o, "metadata", "name")
		d := map[string]any{"size_bytes": round(size), "needed_bytes": round(need)}
		if size < need {
			d["problems"] = []string{"the bundled database's volume is smaller than the audit quota and the sizing guide's room for the rest of the data"}
			res.Findings = append(res.Findings, finding(c, "high", subject, d))
		} else {
			res.Observations = append(res.Observations, observation(c, subject, "verified", d))
		}
	}
	return res, nil
}

func round(f float64) int64 { return int64(f + 0.5) }

// releaseRequests sums the CPU and memory the release's workloads request:
// each Deployment's and StatefulSet's replicas, each DaemonSet once per
// schedulable node, each CloudNativePG Cluster's instances (containers and
// restartable init containers).
func releaseRequests(release []map[string]any, nodes int) (cpu, mem float64) {
	add := func(n float64, containers ...any) {
		for _, cs := range containers {
			list, _ := cs.([]any)
			for _, ct := range list {
				if p := dig(ct, "restartPolicy"); p != nil && p != "Always" {
					continue // a run-to-completion init container
				}
				q, _ := parseQuantity(str(ct, "resources", "requests", "cpu"))
				m, _ := parseQuantity(str(ct, "resources", "requests", "memory"))
				cpu, mem = cpu+n*q, mem+n*m
			}
		}
	}
	for _, o := range release {
		switch o["kind"] {
		case "Deployment", "StatefulSet":
			n := 1.0
			if r, ok := asInt(dig(o, "spec", "replicas")); ok {
				n = float64(r)
			}
			spec := dig(o, "spec", "template", "spec")
			add(n, dig(spec, "containers"), initSidecars(spec))
		case "DaemonSet":
			spec := dig(o, "spec", "template", "spec")
			add(float64(nodes), dig(spec, "containers"), initSidecars(spec))
		case "Cluster":
			if !strings.HasPrefix(str(o, "apiVersion"), "postgresql.cnpg.io/") {
				continue
			}
			n := 1.0
			if r, ok := asInt(dig(o, "spec", "instances")); ok {
				n = float64(r)
			}
			add(n, []any{map[string]any{"resources": dig(o, "spec", "resources")}})
		}
	}
	return cpu, mem
}

// initSidecars are the init containers that keep running (restartPolicy
// Always).
func initSidecars(spec any) []any {
	var out []any
	list, _ := dig(spec, "initContainers").([]any)
	for _, c := range list {
		if dig(c, "restartPolicy") == "Always" {
			out = append(out, c)
		}
	}
	return out
}

type claimClass struct {
	class string
	by    []string
}

// releaseClaims are the storage classes the release's volumes ask for ("":
// the default), with the objects asking: StatefulSets' volume claim
// templates, CloudNativePG Clusters' storage and the release's own
// PersistentVolumeClaims (not those objreader.Applied derives).
func releaseClaims(release []map[string]any) []claimClass {
	by := map[string][]string{}
	derived := map[string]bool{}
	for _, o := range release {
		ns, name := str(o, "metadata", "namespace"), str(o, "metadata", "name")
		switch o["kind"] {
		case "StatefulSet":
			vcts, _ := dig(o, "spec", "volumeClaimTemplates").([]any)
			for _, v := range vcts {
				derived[ns+"/"+str(v, "metadata", "name")+"-"+name+"-0"] = true
				by[str(v, "spec", "storageClassName")] = append(by[str(v, "spec", "storageClassName")], "statefulset/"+ns+"/"+name)
			}
		case "Cluster":
			if strings.HasPrefix(str(o, "apiVersion"), "postgresql.cnpg.io/") {
				derived[ns+"/"+name+"-1"] = true
				by[str(o, "spec", "storage", "storageClass")] = append(by[str(o, "spec", "storage", "storageClass")], "cluster/"+ns+"/"+name)
			}
		}
	}
	for _, o := range release {
		ns, name := str(o, "metadata", "namespace"), str(o, "metadata", "name")
		if o["kind"] == "PersistentVolumeClaim" && !derived[ns+"/"+name] {
			by[str(o, "spec", "storageClassName")] = append(by[str(o, "spec", "storageClassName")], "persistentvolumeclaim/"+ns+"/"+name)
		}
	}
	var out []claimClass
	for _, k := range sortedKeys(by) {
		v := slices.Clone(by[k])
		sort.Strings(v)
		out = append(out, claimClass{class: k, by: v})
	}
	return out
}

// releaseAuditQuota is the audit service's FAIR_AUDIT_STORAGE_QUOTA in the
// release (bytes; 0 when absent).
func releaseAuditQuota(release []map[string]any) float64 {
	for _, o := range release {
		if o["kind"] != "Deployment" {
			continue
		}
		cs, _ := dig(o, "spec", "template", "spec", "containers").([]any)
		for _, c := range cs {
			env, _ := dig(c, "env").([]any)
			for _, e := range env {
				if str(e, "name") == "FAIR_AUDIT_STORAGE_QUOTA" {
					if q, err := parseQuantity(str(e, "value")); err == nil {
						return q
					}
				}
			}
		}
	}
	return 0
}
