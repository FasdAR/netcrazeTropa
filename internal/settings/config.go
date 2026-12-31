package settings

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/FasdAR/netcrazeTropa/internal/diagnostic"
	"go.yaml.in/yaml/v3"
)

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

type Router struct {
	Name, URL, Login, Password, Token string
	InterfaceID                       string
	ServicesPaths                     []string
}

// Equal reports whether both configurations select the same router and settings.
func (r Router) Equal(other Router) bool {
	return r.Name == other.Name && r.URL == other.URL && r.Login == other.Login &&
		r.Password == other.Password && r.Token == other.Token && r.InterfaceID == other.InterfaceID &&
		slices.Equal(r.ServicesPaths, other.ServicesPaths)
}

type routerYAML struct {
	Name     string `yaml:"name"`
	URL      string `yaml:"url"`
	Login    string `yaml:"login"`
	Password string `yaml:"password"`
	Token    string `yaml:"token"`
	VPN      struct {
		InterfaceID  string    `yaml:"interfaceId"`
		ServicesPath yaml.Node `yaml:"services-path"`
	} `yaml:"vpn"`
}

// Decode strictly, without reflecting YAML scalars (which may contain secrets) into errors.
func readYAML(path string, value any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	d := yaml.NewDecoder(f)
	d.KnownFields(true)
	if err := d.Decode(value); err != nil {
		return diagnostic.WithDetail(fmt.Errorf("invalid YAML in %q: check fields and value types", path), err)
	}
	var extra any
	if err := d.Decode(&extra); !errors.Is(err, io.EOF) {
		return diagnostic.WithDetail(fmt.Errorf("expected one YAML document in %q", path), err)
	}
	return nil
}

func LoadRouter(path, name string) (Router, error) {
	return loadRouter(path, name, "")
}

// LoadAWGRouter uses an explicit interface without requiring service routing settings.
func LoadAWGRouter(path, name, interfaceID string) (Router, error) {
	if !identifier.MatchString(interfaceID) {
		return Router{}, errors.New("invalid --interface-id")
	}
	return loadRouter(path, name, interfaceID)
}

// RouterSummary contains the non-credential fields shown by config routers.
type RouterSummary struct {
	Name, URL, Auth string
}

// LoadRouterSummaries validates router endpoints without requiring VPN settings.
func LoadRouterSummaries(path string) ([]RouterSummary, error) {
	routers, err := readRouters(path)
	if err != nil {
		return nil, err
	}
	summaries := make([]RouterSummary, 0, len(routers))
	for _, r := range routers {
		auth, err := routerAuth(r)
		if err != nil {
			return nil, fmt.Errorf("router %q: %w", r.Name, err)
		}
		summaries = append(summaries, RouterSummary{Name: r.Name, URL: r.URL, Auth: auth})
	}
	return summaries, nil
}

func readRouters(path string) ([]routerYAML, error) {
	var cfg struct {
		Routers []routerYAML `yaml:"routers"`
	}
	if err := readYAML(path, &cfg); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(cfg.Routers))
	for _, r := range cfg.Routers {
		if !identifier.MatchString(r.Name) {
			return nil, errors.New("invalid router name in config")
		}
		if seen[r.Name] {
			return nil, fmt.Errorf("duplicate router %q", r.Name)
		}
		seen[r.Name] = true
	}
	return cfg.Routers, nil
}

func loadRouter(path, name, interfaceID string) (Router, error) {
	routers, err := readRouters(path)
	if err != nil {
		return Router{}, err
	}
	var selected routerYAML
	for _, r := range routers {
		if r.Name == name {
			selected = r
			break
		}
	}
	if selected.Name == "" {
		return Router{}, fmt.Errorf("router %q not found in config", name)
	}
	if _, err := routerAuth(selected); err != nil {
		return Router{}, err
	}
	router := Router{Name: selected.Name, URL: selected.URL, Login: selected.Login, Password: selected.Password, Token: selected.Token, InterfaceID: interfaceID}
	if interfaceID != "" {
		return router, nil
	}
	if !identifier.MatchString(selected.VPN.InterfaceID) {
		return Router{}, errors.New("invalid vpn.interfaceId")
	}
	services, err := resolveServicesPaths(&selected.VPN.ServicesPath, path)
	if err != nil {
		return Router{}, err
	}
	router.InterfaceID, router.ServicesPaths = selected.VPN.InterfaceID, services
	return router, nil
}

func routerAuth(r routerYAML) (string, error) {
	u, err := url.Parse(r.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("router URL must be an HTTP(S) URL without embedded credentials, query, or fragment")
	}
	if r.Token != "" {
		if r.Login != "" || r.Password != "" {
			return "", errors.New("router token cannot be combined with login or password")
		}
		if strings.TrimSpace(r.Token) == "" || u.Scheme != "https" {
			return "", errors.New("router token must be non-blank and requires HTTPS")
		}
		return "token", nil
	}
	if strings.TrimSpace(r.Login) == "" || r.Password == "" {
		return "", errors.New("router requires a token or both login and password")
	}
	return "account", nil
}

func resolveServicesPaths(node *yaml.Node, configPath string) ([]string, error) {
	if node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	if node.Kind == 0 || node.ShortTag() == "!!null" {
		return nil, errors.New("vpn.services-path is required")
	}
	items := []*yaml.Node{node}
	if node.Kind == yaml.SequenceNode {
		items = node.Content
	}
	if len(items) == 0 {
		return nil, errors.New("vpn.services-path must not be empty")
	}
	paths := make([]string, 0, len(items))
	for _, item := range items {
		if item.Kind == yaml.AliasNode {
			item = item.Alias
		}
		if item.Kind != yaml.ScalarNode || item.ShortTag() != "!!str" || strings.TrimSpace(item.Value) == "" {
			return nil, errors.New("vpn.services-path must be a non-blank string or a list of non-blank strings")
		}
		path := item.Value
		if !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(configPath), path)
		}
		path, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		paths = append(paths, path)
	}
	return paths, nil
}

type Source string

const (
	SourceIPList Source = "iplist"
	SourceV2Fly  Source = "v2fly"
	SourceAll    Source = "all"
	SourceDirect Source = "direct"
)

type DirectData struct {
	Domains, CIDRs []string
}

type Service struct {
	Name    string
	Kinds   []string
	Sources []Source
	Direct  *DirectData
}

// LoadServices keeps file and YAML mapping order for domain deduplication.
func LoadServices(paths ...string) ([]Service, error) {
	var services []Service
	names := make(map[string]bool)
	for _, path := range paths {
		list, err := loadServicesFile(path, names)
		if err != nil {
			return nil, fmt.Errorf("load services from %q: %w", path, err)
		}
		services = append(services, list...)
	}
	return services, nil
}

func loadServicesFile(path string, names map[string]bool) ([]Service, error) {
	var cfg struct {
		Services yaml.Node `yaml:"services"`
	}
	if err := readYAML(path, &cfg); err != nil {
		return nil, err
	}
	if cfg.Services.Kind != yaml.MappingNode || len(cfg.Services.Content) == 0 {
		return nil, errors.New("services must be a non-empty mapping")
	}
	var services []Service
	for i := 0; i < len(cfg.Services.Content); i += 2 {
		key, value := cfg.Services.Content[i], cfg.Services.Content[i+1]
		name := key.Value
		if key.ShortTag() != "!!str" || !identifier.MatchString(name) {
			return nil, errors.New("invalid service name")
		}
		if names[name] {
			return nil, fmt.Errorf("duplicate service %q", name)
		}
		names[name] = true
		service, err := loadService(name, value)
		if err != nil {
			return nil, fmt.Errorf("service %q: %w", name, err)
		}
		services = append(services, service)
	}
	return services, nil
}

func loadService(name string, node *yaml.Node) (Service, error) {
	fields, err := mappingFields(node, "types", "sources", "direct")
	if err != nil {
		return Service{}, err
	}
	kinds, err := selectorList(fields["types"], "domain", "cidr")
	if err != nil {
		return Service{}, fmt.Errorf("types: %w", err)
	}
	service := Service{Name: name, Kinds: kinds, Sources: []Source{SourceAll}}
	if node := fields["sources"]; node != nil {
		values, err := selectorList(node, string(SourceIPList), string(SourceV2Fly), string(SourceAll), string(SourceDirect))
		if err != nil {
			return Service{}, fmt.Errorf("sources: %w", err)
		}
		service.Sources = make([]Source, 0, len(values))
		for _, value := range values {
			service.Sources = append(service.Sources, Source(value))
		}
	}
	all := slices.Contains(service.Sources, SourceAll)
	direct := slices.Contains(service.Sources, SourceDirect)
	if node := fields["direct"]; node != nil {
		if !all && !direct {
			return Service{}, errors.New("direct block requires all or direct in sources")
		}
		data, err := loadDirect(node)
		if err != nil {
			return Service{}, fmt.Errorf("direct: %w", err)
		}
		service.Direct = &data
	} else if direct && !all {
		return Service{}, errors.New("direct source requires a direct block")
	}
	return service, nil
}

func loadDirect(node *yaml.Node) (DirectData, error) {
	fields, err := mappingFields(node, "domain", "cidr")
	if err != nil {
		return DirectData{}, err
	}
	domains, err := stringList(fields["domain"])
	if err != nil {
		return DirectData{}, fmt.Errorf("domain: %w", err)
	}
	cidrs, err := stringList(fields["cidr"])
	if err != nil {
		return DirectData{}, fmt.Errorf("cidr: %w", err)
	}
	return DirectData{Domains: domains, CIDRs: cidrs}, nil
}

// YAML nodes bypass Decoder.KnownFields, so validate nested keys here.
func mappingFields(node *yaml.Node, allowed ...string) (map[string]*yaml.Node, error) {
	if node.Kind != yaml.MappingNode {
		return nil, errors.New("expected a mapping")
	}
	fields := make(map[string]*yaml.Node, len(allowed))
	for i := 0; i < len(node.Content); i += 2 {
		key := node.Content[i]
		if key.ShortTag() != "!!str" || !slices.Contains(allowed, key.Value) {
			return nil, fmt.Errorf("unknown field: expected one of %v", allowed)
		}
		if fields[key.Value] != nil {
			return nil, fmt.Errorf("duplicate field %q", key.Value)
		}
		fields[key.Value] = node.Content[i+1]
	}
	return fields, nil
}

func stringList(node *yaml.Node) ([]string, error) {
	if node == nil {
		return nil, nil
	}
	if node.Kind != yaml.SequenceNode {
		return nil, errors.New("expected a list of strings")
	}
	values := make([]string, 0, len(node.Content))
	for _, item := range node.Content {
		if item.Kind != yaml.ScalarNode || item.ShortTag() != "!!str" {
			return nil, errors.New("expected a list of strings")
		}
		values = append(values, item.Value)
	}
	return values, nil
}

func selectorList(node *yaml.Node, allowed ...string) ([]string, error) {
	values, err := stringList(node)
	if err != nil {
		return nil, err
	}
	if len(values) == 0 {
		return nil, errors.New("expected a non-empty list")
	}
	seen := map[string]bool{}
	for _, value := range values {
		if !slices.Contains(allowed, value) {
			return nil, fmt.Errorf("expected one of %v", allowed)
		}
		if seen[value] {
			return nil, fmt.Errorf("duplicate value %q", value)
		}
		seen[value] = true
	}
	return values, nil
}
