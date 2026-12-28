package server

import (
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"strings"
	"unicode"
)

type Credentials struct {
	ClientID        string
	ClientSecret    string
	IOSClientID     string
	NativeClientID  string
	NativeClientIDs []string
}

type Config struct {
	PublicURL         string
	ListenAddr        string
	DatabasePath      string
	LogFile           string
	InitialAdminEmail string
	AllowLoopbackHTTP bool
	Microsoft         Credentials
	Google            Credentials
	GitHub            Credentials
}

func LoadConfig(getenv func(string) string) (Config, error) {
	cfg := Config{
		PublicURL:         getenv("UNIAUTH_PUBLIC_URL"),
		ListenAddr:        getenv("UNIAUTH_LISTEN_ADDR"),
		DatabasePath:      getenv("UNIAUTH_DATABASE_PATH"),
		LogFile:           getenv("UNIAUTH_LOG_FILE"),
		InitialAdminEmail: getenv("UNIAUTH_INITIAL_ADMIN_EMAIL"),
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8080"
	}
	if cfg.DatabasePath == "" {
		cfg.DatabasePath = "uniauth.db"
	}
	switch getenv("UNIAUTH_ALLOW_LOOPBACK_HTTP") {
	case "", "false":
	case "true":
		cfg.AllowLoopbackHTTP = true
	default:
		return Config{}, errors.New("UNIAUTH_ALLOW_LOOPBACK_HTTP must be true or false")
	}
	cfg.Microsoft = credentialPair(getenv, "MICROSOFT")
	cfg.Google = credentialPair(getenv, "GOOGLE")
	cfg.GitHub = credentialPair(getenv, "GITHUB")
	cfg.Microsoft.NativeClientID = getenv("UNIAUTH_MICROSOFT_NATIVE_CLIENT_ID")
	if value := getenv("UNIAUTH_MICROSOFT_NATIVE_CLIENT_IDS"); value != "" {
		cfg.Microsoft.NativeClientIDs = strings.Split(value, ",")
	}
	cfg.Google.IOSClientID = getenv("UNIAUTH_GOOGLE_IOS_CLIENT_ID")
	if value := getenv("UNIAUTH_GOOGLE_NATIVE_CLIENT_IDS"); value != "" {
		cfg.Google.NativeClientIDs = strings.Split(value, ",")
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	if cfg.Microsoft.ClientID == "" && cfg.Google.ClientID == "" && cfg.GitHub.ClientID == "" {
		return Config{}, errors.New("at least one OAuth provider must be configured")
	}
	return cfg, nil
}

func credentialPair(getenv func(string) string, name string) Credentials {
	return Credentials{ClientID: getenv("UNIAUTH_" + name + "_CLIENT_ID"), ClientSecret: getenv("UNIAUTH_" + name + "_CLIENT_SECRET")}
}

func (cfg Config) validate() error {
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(cfg.PublicURL, "#") || (u.Path != "" && u.Path != "/") {
		return errors.New("UNIAUTH_PUBLIC_URL must contain only an absolute origin")
	}
	ip := net.ParseIP(u.Hostname())
	loopback := strings.EqualFold(u.Hostname(), "localhost") || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback && cfg.AllowLoopbackHTTP) {
		return errors.New("UNIAUTH_PUBLIC_URL requires HTTPS or explicitly enabled loopback HTTP")
	}
	if _, _, err := net.SplitHostPort(cfg.ListenAddr); err != nil {
		return fmt.Errorf("UNIAUTH_LISTEN_ADDR must be a host:port address: %w", err)
	}
	if cfg.DatabasePath == "" {
		return errors.New("UNIAUTH_DATABASE_PATH is required")
	}
	address, err := mail.ParseAddress(cfg.InitialAdminEmail)
	if err != nil || len(cfg.InitialAdminEmail) > 254 || address.Address != cfg.InitialAdminEmail || strings.IndexFunc(cfg.InitialAdminEmail, unicode.IsSpace) >= 0 {
		return errors.New("UNIAUTH_INITIAL_ADMIN_EMAIL must be a plain email address of at most 254 bytes without whitespace")
	}
	for _, entry := range []struct {
		name        string
		credentials Credentials
	}{{"MICROSOFT", cfg.Microsoft}, {"GOOGLE", cfg.Google}, {"GITHUB", cfg.GitHub}} {
		c := entry.credentials
		if (c.ClientID == "") != (c.ClientSecret == "") {
			return fmt.Errorf("UNIAUTH_%s_CLIENT_ID and UNIAUTH_%s_CLIENT_SECRET must be configured together", entry.name, entry.name)
		}
		if c.ClientID != strings.TrimSpace(c.ClientID) || c.ClientSecret != strings.TrimSpace(c.ClientSecret) {
			return fmt.Errorf("UNIAUTH_%s credentials must not contain surrounding whitespace", entry.name)
		}
		if c.IOSClientID != "" {
			if entry.name != "GOOGLE" {
				return fmt.Errorf("UNIAUTH_%s_IOS_CLIENT_ID is unsupported", entry.name)
			}
			if c.ClientID == "" {
				return errors.New("UNIAUTH_GOOGLE_IOS_CLIENT_ID requires configured provider credentials")
			}
			if c.IOSClientID != strings.TrimSpace(c.IOSClientID) {
				return errors.New("UNIAUTH_GOOGLE_IOS_CLIENT_ID must not contain surrounding whitespace")
			}
		}
		if c.NativeClientID != "" {
			if entry.name != "MICROSOFT" {
				return fmt.Errorf("UNIAUTH_%s_NATIVE_CLIENT_ID is unsupported", entry.name)
			}
			if c.ClientID == "" {
				return errors.New("UNIAUTH_MICROSOFT_NATIVE_CLIENT_ID requires configured provider credentials")
			}
			if c.NativeClientID != strings.TrimSpace(c.NativeClientID) {
				return errors.New("UNIAUTH_MICROSOFT_NATIVE_CLIENT_ID must not contain surrounding whitespace")
			}
		}
		if len(c.NativeClientIDs) > 0 && c.ClientID == "" {
			return fmt.Errorf("UNIAUTH_%s_NATIVE_CLIENT_IDS requires configured provider credentials", entry.name)
		}
		seen := make(map[string]struct{}, len(c.NativeClientIDs))
		for _, id := range c.NativeClientIDs {
			if id == "" || id != strings.TrimSpace(id) {
				return fmt.Errorf("UNIAUTH_%s_NATIVE_CLIENT_IDS must contain nonempty IDs without surrounding whitespace", entry.name)
			}
			if _, ok := seen[id]; ok {
				return fmt.Errorf("UNIAUTH_%s_NATIVE_CLIENT_IDS must not contain duplicates", entry.name)
			}
			seen[id] = struct{}{}
		}
	}
	return nil
}
