package settings

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/FasdAR/netcrazeTropa/internal/diagnostic"
	"go.yaml.in/yaml/v3"
)

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

type Router struct {
	Name, URL, Login, Password, Token string
	InterfaceID, ServicesPath         string
}

type routerYAML struct {
	Name     string `yaml:"name"`
	URL      string `yaml:"url"`
	Login    string `yaml:"login"`
	Password string `yaml:"password"`
	Token    string `yaml:"token"`
	VPN      struct {
		InterfaceID  string `yaml:"interfaceId"`
		ServicesPath string `yaml:"services-path"`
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

func loadRouter(path, name, interfaceID string) (Router, error) {
	var cfg struct {
		Routers []routerYAML `yaml:"routers"`
	}
	if err := readYAML(path, &cfg); err != nil {
		return Router{}, err
	}
	seen := make(map[string]bool, len(cfg.Routers))
	var selected routerYAML
	for _, r := range cfg.Routers {
		if !identifier.MatchString(r.Name) {
			return Router{}, errors.New("invalid router name in config")
		}
		if seen[r.Name] {
			return Router{}, fmt.Errorf("duplicate router %q", r.Name)
		}
		seen[r.Name] = true
		if r.Name == name {
			selected = r
		}
	}
	if selected.Name == "" {
		return Router{}, fmt.Errorf("router %q not found in config", name)
	}
	u, err := url.Parse(selected.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return Router{}, errors.New("router URL must be an HTTP(S) URL without embedded credentials, query, or fragment")
	}
	if selected.Token != "" {
		if selected.Login != "" || selected.Password != "" {
			return Router{}, errors.New("router token cannot be combined with login or password")
		}
		if strings.TrimSpace(selected.Token) == "" || u.Scheme != "https" {
			return Router{}, errors.New("router token must be non-blank and requires HTTPS")
		}
	} else if strings.TrimSpace(selected.Login) == "" || selected.Password == "" {
		return Router{}, errors.New("router requires a token or both login and password")
	}
	router := Router{Name: selected.Name, URL: selected.URL, Login: selected.Login, Password: selected.Password, Token: selected.Token, InterfaceID: interfaceID}
	if interfaceID != "" {
		return router, nil
	}
	if !identifier.MatchString(selected.VPN.InterfaceID) {
		return Router{}, errors.New("invalid vpn.interfaceId")
	}
	if strings.TrimSpace(selected.VPN.ServicesPath) == "" {
		return Router{}, errors.New("vpn.services-path is required")
	}
	services := selected.VPN.ServicesPath
	if !filepath.IsAbs(services) {
		services = filepath.Join(filepath.Dir(path), services)
	}
	services, err = filepath.Abs(services)
	if err != nil {
		return Router{}, err
	}
	router.InterfaceID, router.ServicesPath = selected.VPN.InterfaceID, services
	return router, nil
}

type Service struct {
	Name  string
	Kinds []string
}

// LoadServices keeps the order of the YAML mapping for domain deduplication.
func LoadServices(path string) ([]Service, error) {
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
	names := make(map[string]bool)
	for i := 0; i < len(cfg.Services.Content); i += 2 {
		key, value := cfg.Services.Content[i], cfg.Services.Content[i+1]
		name := key.Value
		var kinds []string
		if key.ShortTag() != "!!str" || !identifier.MatchString(name) || value.Decode(&kinds) != nil || len(kinds) == 0 {
			return nil, errors.New("each service requires a valid name and at least one type")
		}
		if names[name] {
			return nil, fmt.Errorf("duplicate service %q", name)
		}
		names[name] = true
		seen := map[string]bool{}
		for _, kind := range kinds {
			if kind != "domain" && kind != "cidr" {
				return nil, fmt.Errorf("service %q: expected domain or cidr", name)
			}
			if seen[kind] {
				return nil, fmt.Errorf("service %q: duplicate type %q", name, kind)
			}
			seen[kind] = true
		}
		services = append(services, Service{Name: name, Kinds: kinds})
	}
	return services, nil
}
