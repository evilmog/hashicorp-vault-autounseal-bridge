package main

import (
    "context"
    "crypto/aes"
    "crypto/cipher"
    "crypto/rand"
    "encoding/base64"
    "encoding/hex"
    "encoding/json"
    "errors"
    "flag"
    "fmt"
    "io"
    "log"
    "net/http"
    "os"
    "os/signal"
    "path/filepath"
    "sort"
    "strings"
    "sync"
    "syscall"
    "time"
)

type Config struct {
    ListenAddr      string `json:"listen_addr"`
    PersistPath     string `json:"persist_path"`
    AdminToken      string `json:"admin_token"`
    AutoFlush       bool   `json:"auto_flush"`
    FlushOnShutdown bool   `json:"flush_on_shutdown"`
    LogRequests     bool   `json:"log_requests"`
    PrettyJSON      bool   `json:"pretty_json"`
}

type TokenRecord struct {
    ID          string    `json:"id"`
    Token       string    `json:"token"`
    Description string    `json:"description,omitempty"`
    CreatedAt   time.Time `json:"created_at"`
}

type PersistedState struct {
    Keys       map[string]string       `json:"keys"`
    Tokens     map[string]*TokenRecord `json:"tokens"`
    SavedAt    time.Time               `json:"saved_at"`
    ModifiedAt time.Time               `json:"modified_at"`
}

type Server struct {
    cfg          Config
    logger       *log.Logger
    mu           sync.RWMutex
    keys         map[string][]byte
    tokensByID   map[string]*TokenRecord
    tokenToID    map[string]string
    lastSavedAt  time.Time
    lastMutated  time.Time
}

type encryptRequest struct {
    Plaintext string `json:"plaintext"`
}

type decryptRequest struct {
    Ciphertext string `json:"ciphertext"`
}

type createTokenRequest struct {
    Description string `json:"description"`
}

type envelope struct {
    V         int    `json:"v"`
    KeyName   string `json:"key_name"`
    Nonce     string `json:"nonce"`
    Ciphertext string `json:"ciphertext"`
}

var base62 = []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")

func main() {
    var configPath string
    flag.StringVar(&configPath, "config", "config.json", "path to config file")
    flag.Parse()

    cfg, err := loadConfig(configPath)
    if err != nil {
        log.Fatalf("load config: %v", err)
    }
    if cfg.ListenAddr == "" {
        cfg.ListenAddr = "127.0.0.1:18080"
    }
    if cfg.PersistPath == "" {
        cfg.PersistPath = "./bridge-state.json"
    }
    if cfg.AdminToken == "" {
        log.Fatal("config admin_token is required")
    }

    srv := &Server{
        cfg:        cfg,
        logger:     log.New(os.Stdout, "bridge ", log.LstdFlags|log.Lmicroseconds),
        keys:       map[string][]byte{},
        tokensByID: map[string]*TokenRecord{},
        tokenToID:  map[string]string{},
    }
    if err := srv.loadState(); err != nil {
        log.Fatalf("load state: %v", err)
    }

    mux := http.NewServeMux()
    mux.HandleFunc("/healthz", srv.handleHealth)
    mux.HandleFunc("/admin/flush", srv.requireAdmin(srv.handleFlush))
    mux.HandleFunc("/admin/tokens", srv.requireAdmin(srv.handleTokens))
    mux.HandleFunc("/admin/tokens/", srv.requireAdmin(srv.handleTokenByID))
    mux.HandleFunc("/v1/transit/encrypt/", srv.requireTransit(srv.handleEncrypt))
    mux.HandleFunc("/v1/transit/decrypt/", srv.requireTransit(srv.handleDecrypt))

    handler := http.Handler(mux)
    if cfg.LogRequests {
        handler = srv.loggingMiddleware(handler)
    }

    httpSrv := &http.Server{Addr: cfg.ListenAddr, Handler: handler}

    ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
    defer stop()

    go func() {
        <-ctx.Done()
        shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
        defer cancel()
        if srv.cfg.FlushOnShutdown {
            if err := srv.flush(); err != nil {
                srv.logger.Printf("flush on shutdown failed: %v", err)
            }
        }
        _ = httpSrv.Shutdown(shutdownCtx)
    }()

    srv.logger.Printf("listening on %s", cfg.ListenAddr)
    if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
        log.Fatalf("listen: %v", err)
    }
}

func loadConfig(path string) (Config, error) {
    var cfg Config
    raw, err := os.ReadFile(path)
    if err != nil {
        return cfg, err
    }
    if err := json.Unmarshal(raw, &cfg); err != nil {
        return cfg, err
    }
    return cfg, nil
}

func (s *Server) loadState() error {
    raw, err := os.ReadFile(s.cfg.PersistPath)
    if err != nil {
        if errors.Is(err, os.ErrNotExist) {
            return nil
        }
        return err
    }
    var st PersistedState
    if err := json.Unmarshal(raw, &st); err != nil {
        return err
    }
    s.mu.Lock()
    defer s.mu.Unlock()
    for name, keyB64 := range st.Keys {
        key, err := base64.StdEncoding.DecodeString(keyB64)
        if err != nil {
            return fmt.Errorf("decode key %s: %w", name, err)
        }
        s.keys[name] = key
    }
    for id, rec := range st.Tokens {
        clone := *rec
        s.tokensByID[id] = &clone
        s.tokenToID[clone.Token] = id
    }
    s.lastSavedAt = st.SavedAt
    s.lastMutated = st.ModifiedAt
    return nil
}

func (s *Server) flush() error {
    s.mu.RLock()
    st := PersistedState{
        Keys:       map[string]string{},
        Tokens:     map[string]*TokenRecord{},
        SavedAt:    time.Now().UTC(),
        ModifiedAt: s.lastMutated,
    }
    for name, key := range s.keys {
        st.Keys[name] = base64.StdEncoding.EncodeToString(key)
    }
    for id, rec := range s.tokensByID {
        clone := *rec
        st.Tokens[id] = &clone
    }
    s.mu.RUnlock()

    if err := os.MkdirAll(filepath.Dir(s.cfg.PersistPath), 0o755); err != nil {
        return err
    }
    var raw []byte
    var err error
    if s.cfg.PrettyJSON {
        raw, err = json.MarshalIndent(st, "", "  ")
    } else {
        raw, err = json.Marshal(st)
    }
    if err != nil {
        return err
    }
    tmp := s.cfg.PersistPath + ".tmp"
    if err := os.WriteFile(tmp, raw, 0o600); err != nil {
        return err
    }
    if err := os.Rename(tmp, s.cfg.PersistPath); err != nil {
        return err
    }
    s.mu.Lock()
    s.lastSavedAt = st.SavedAt
    s.mu.Unlock()
    return nil
}

func (s *Server) maybeAutoFlush() {
    if s.cfg.AutoFlush {
        if err := s.flush(); err != nil {
            s.logger.Printf("auto flush failed: %v", err)
        }
    }
}

func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        start := time.Now()
        next.ServeHTTP(w, r)
        s.logger.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start))
    })
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        if extractToken(r) != s.cfg.AdminToken {
            writeJSON(w, http.StatusForbidden, map[string]any{"errors": []string{"permission denied"}}, false)
            return
        }
        next(w, r)
    }
}

func (s *Server) requireTransit(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        tok := extractToken(r)
        s.mu.RLock()
        _, ok := s.tokenToID[tok]
        s.mu.RUnlock()
        if !ok {
            writeJSON(w, http.StatusForbidden, map[string]any{"errors": []string{"permission denied"}}, false)
            return
        }
        next(w, r)
    }
}

func extractToken(r *http.Request) string {
    if tok := strings.TrimSpace(r.Header.Get("X-Vault-Token")); tok != "" {
        return tok
    }
    auth := strings.TrimSpace(r.Header.Get("Authorization"))
    if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
        return strings.TrimSpace(auth[7:])
    }
    return ""
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodGet {
        writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errors": []string{"method not allowed"}}, false)
        return
    }
    s.mu.RLock()
    defer s.mu.RUnlock()
    writeJSON(w, http.StatusOK, map[string]any{
        "ok": true,
        "listen_addr": s.cfg.ListenAddr,
        "persist_path": s.cfg.PersistPath,
        "token_count": len(s.tokensByID),
        "key_count": len(s.keys),
        "last_saved_at": s.lastSavedAt,
    }, s.cfg.PrettyJSON)
}

func (s *Server) handleFlush(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errors": []string{"method not allowed"}}, false)
        return
    }
    if err := s.flush(); err != nil {
        writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{err.Error()}}, false)
        return
    }
    writeJSON(w, http.StatusOK, map[string]any{"ok": true}, s.cfg.PrettyJSON)
}

func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request) {
    switch r.Method {
    case http.MethodGet:
        s.listTokens(w)
    case http.MethodPost:
        s.createToken(w, r)
    default:
        writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errors": []string{"method not allowed"}}, false)
    }
}

func (s *Server) listTokens(w http.ResponseWriter) {
    s.mu.RLock()
    tokens := make([]TokenRecord, 0, len(s.tokensByID))
    for _, rec := range s.tokensByID {
        clone := *rec
        if len(clone.Token) > 12 {
            clone.Token = clone.Token[:12] + "..."
        } else {
            clone.Token = "***"
        }
        tokens = append(tokens, clone)
    }
    s.mu.RUnlock()
    sort.Slice(tokens, func(i, j int) bool {
        return tokens[i].CreatedAt.Before(tokens[j].CreatedAt)
    })
    writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"tokens": tokens}}, s.cfg.PrettyJSON)
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
    var req createTokenRequest
    _ = json.NewDecoder(r.Body).Decode(&req)
    rec := &TokenRecord{
        ID:          randomBase62(24),
        Token:       "hvs." + randomHex(20),
        Description: req.Description,
        CreatedAt:   time.Now().UTC(),
    }
    s.mu.Lock()
    s.tokensByID[rec.ID] = rec
    s.tokenToID[rec.Token] = rec.ID
    s.lastMutated = time.Now().UTC()
    s.mu.Unlock()
    s.maybeAutoFlush()
    writeJSON(w, http.StatusCreated, map[string]any{"data": rec}, s.cfg.PrettyJSON)
}

func (s *Server) handleTokenByID(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodDelete {
        writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errors": []string{"method not allowed"}}, false)
        return
    }
    id := strings.TrimPrefix(r.URL.Path, "/admin/tokens/")
    if id == "" || strings.Contains(id, "/") {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid token id"}}, false)
        return
    }
    s.mu.Lock()
    rec, ok := s.tokensByID[id]
    if ok {
        delete(s.tokenToID, rec.Token)
        delete(s.tokensByID, id)
        s.lastMutated = time.Now().UTC()
    }
    s.mu.Unlock()
    if !ok {
        writeJSON(w, http.StatusNotFound, map[string]any{"errors": []string{"token not found"}}, false)
        return
    }
    s.maybeAutoFlush()
    writeJSON(w, http.StatusOK, map[string]any{"ok": true}, s.cfg.PrettyJSON)
}

func (s *Server) handleEncrypt(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost && r.Method != http.MethodPut {
        writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errors": []string{"method not allowed"}}, false)
        return
    }
    keyName := strings.TrimPrefix(r.URL.Path, "/v1/transit/encrypt/")
    if keyName == "" || strings.Contains(keyName, "/") {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid key name"}}, false)
        return
    }
    var req encryptRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid json"}}, false)
        return
    }
    plaintext, err := base64.StdEncoding.DecodeString(req.Plaintext)
    if err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"plaintext must be base64"}}, false)
        return
    }
    key, created := s.getOrCreateKey(keyName)
    if created {
        s.maybeAutoFlush()
    }
    block, err := aes.NewCipher(key)
    if err != nil {
        writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{err.Error()}}, false)
        return
    }
    gcm, err := cipher.NewGCM(block)
    if err != nil {
        writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{err.Error()}}, false)
        return
    }
    nonce := make([]byte, gcm.NonceSize())
    if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
        writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{err.Error()}}, false)
        return
    }
    ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
    env := envelope{
        V: 1, KeyName: keyName,
        Nonce: base64.StdEncoding.EncodeToString(nonce),
        Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
    }
    envJSON, _ := json.Marshal(env)
    out := "vault:v1:" + base64.StdEncoding.EncodeToString(envJSON)
    writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"ciphertext": out, "key_version": 1}}, s.cfg.PrettyJSON)
}

func (s *Server) handleDecrypt(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost && r.Method != http.MethodPut {
        writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"errors": []string{"method not allowed"}}, false)
        return
    }
    pathKeyName := strings.TrimPrefix(r.URL.Path, "/v1/transit/decrypt/")
    if pathKeyName == "" || strings.Contains(pathKeyName, "/") {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid key name"}}, false)
        return
    }
    var req decryptRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid json"}}, false)
        return
    }
    if !strings.HasPrefix(req.Ciphertext, "vault:v1:") {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid ciphertext format"}}, false)
        return
    }
    envJSON, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(req.Ciphertext, "vault:v1:"))
    if err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid ciphertext encoding"}}, false)
        return
    }
    var env envelope
    if err := json.Unmarshal(envJSON, &env); err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid ciphertext envelope"}}, false)
        return
    }
    if env.KeyName != pathKeyName {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"ciphertext key mismatch"}}, false)
        return
    }
    s.mu.RLock()
    key, ok := s.keys[pathKeyName]
    s.mu.RUnlock()
    if !ok {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"unknown key"}}, false)
        return
    }
    nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
    if err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid nonce"}}, false)
        return
    }
    ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
    if err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"invalid ciphertext"}}, false)
        return
    }
    block, err := aes.NewCipher(key)
    if err != nil {
        writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{err.Error()}}, false)
        return
    }
    gcm, err := cipher.NewGCM(block)
    if err != nil {
        writeJSON(w, http.StatusInternalServerError, map[string]any{"errors": []string{err.Error()}}, false)
        return
    }
    plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
    if err != nil {
        writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []string{"decrypt failed"}}, false)
        return
    }
    writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"plaintext": base64.StdEncoding.EncodeToString(plaintext)}}, s.cfg.PrettyJSON)
}

func (s *Server) getOrCreateKey(name string) ([]byte, bool) {
    s.mu.RLock()
    key, ok := s.keys[name]
    s.mu.RUnlock()
    if ok {
        return key, false
    }
    key = make([]byte, 32)
    _, _ = io.ReadFull(rand.Reader, key)
    s.mu.Lock()
    defer s.mu.Unlock()
    if existing, ok := s.keys[name]; ok {
        return existing, false
    }
    s.keys[name] = key
    s.lastMutated = time.Now().UTC()
    return key, true
}

func writeJSON(w http.ResponseWriter, status int, payload any, pretty bool) {
    w.Header().Set("Content-Type", "application/json")
    w.WriteHeader(status)
    var raw []byte
    var err error
    if pretty {
        raw, err = json.MarshalIndent(payload, "", "  ")
    } else {
        raw, err = json.Marshal(payload)
    }
    if err != nil {
        _, _ = w.Write([]byte(`{"errors":["json encode failed"]}`))
        return
    }
    _, _ = w.Write(raw)
}

func randomHex(nBytes int) string {
    b := make([]byte, nBytes)
    _, _ = io.ReadFull(rand.Reader, b)
    return hex.EncodeToString(b)
}

func randomBase62(length int) string {
    out := make([]byte, length)
    buf := make([]byte, length)
    _, _ = io.ReadFull(rand.Reader, buf)
    for i := range out {
        out[i] = base62[int(buf[i])%len(base62)]
    }
    return string(out)
}
