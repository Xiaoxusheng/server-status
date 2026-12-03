package main

// vault_quick_ingest.go 随手记超级采集引擎：
//   - 支持手机 /vault-quick 页面、浏览器书签（Bookmarklet）与 iOS 快捷指令（Bearer Token）；
//   - 提交网页链接时自动安全抓取正文（严格公网 IP SSRF 防护 + DNS 重绑定防护 + 512KB 上限 + 纯 Go 正文提取）；
//   - 支持上传/粘贴手机长截图（5MB 上限 + 魔数白名单校验），直接喂给多模态 LLM 解读截图内容；
//   - 原文始终先落待提炼收件箱（永不丢线索），开启自动蒸馏后自动进入 AI 蒸馏待审队列（拟好 slug、中英文别名、[[互链]]），
//     回电脑在面板点「批准入库」瞬间全线 Agent 可检索。

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	vaultQuickMaxBodyBytes      = 8 << 20   // 8MB（兼容 5MB 截图 Base64 编码后约 6.7MB 载荷）
	vaultQuickMaxImageBytes     = 5 << 20   // 5MB 原始图片上限
	vaultArticleMaxFetchBytes   = 512 << 10 // 512KB 网页 HTML 抓取上限
	vaultArticleFetchTimeout    = 10 * time.Second
	vaultArticleMaxExtractRunes = 6000
	vaultQuickAsyncDistillLimit = 90 * time.Second
)

// vaultArticleHTTPClientOverride 仅供单元测试注入 httptest.Server 客户端，生产环境恒为 nil
var vaultArticleHTTPClientOverride *http.Client

var (
	vaultCGNATCIDR      = mustParseCIDR("100.64.0.0/10")
	vaultBenchmarkCIDR  = mustParseCIDR("198.18.0.0/15")
	vaultHTMLNoiseRe    = regexp.MustCompile(`(?is)<(script|style|noscript|svg|iframe|nav|footer|header|aside|form)\b[^>]*>.*?</(script|style|noscript|svg|iframe|nav|footer|header|aside|form)>`)
	vaultHTMLCommentRe  = regexp.MustCompile(`(?s)<!--.*?-->`)
	vaultHTMLTitleRe    = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	vaultHTMLMetaTagRe  = regexp.MustCompile(`(?is)<meta\b[^>]+>`)
	vaultHTMLBlockEndRe = regexp.MustCompile(`(?i)</?(p|div|section|article|main|h[1-6]|li|tr|blockquote|pre|br|hr)\b[^>]*>`)
	vaultHTMLTagRe      = regexp.MustCompile(`(?s)<[^>]+>`)
	vaultMultiSpaceRe   = regexp.MustCompile(`[ \t\r\f\v]+`)
	vaultMultiBlankRe   = regexp.MustCompile(`\n{3,}`)
)

func mustParseCIDR(cidr string) *net.IPNet {
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return n
}

// ==================== 1. 严格 SSRF 防护公网文章抓取 ====================

// vaultIsPublicIP 判断 IP 是否严格为公网单播地址（拒绝回环、私网 RFC1918、链路本地、CGNAT、Fake-IP、IPv6 ULA、组播等）。
// 用于校验用户直接输入的字面 IP，严禁直接传入 http://198.18.x.x 等内网/保留段地址。
func vaultIsPublicIP(ip net.IP) bool {
	return vaultIsDialableArticleIP(ip, false)
}

// vaultIsDialableArticleIP 判断文章抓取拨号目标 IP 是否安全。
// 当 fromDomainDNS=true（即用户提交的是已过白名单校验的公网域名）时，允许透明代理标准 Fake-IP 段 198.18.0.0/15，
// 兼容家庭软路由（Clash / Mihomo / Sing-Box）出站；始终严禁回环、RFC1918 局域网、链路本地/云元数据与 CGNAT。
func vaultIsDialableArticleIP(ip net.IP, fromDomainDNS bool) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || !ip.IsGlobalUnicast() {
		return false
	}
	if vaultCGNATCIDR.Contains(ip) {
		return false
	}
	if vaultBenchmarkCIDR.Contains(ip) {
		return fromDomainDNS
	}
	return true
}

// vaultValidatePublicArticleURL 校验待抓取文章链接（仅允许 http/https 公网目标，拒绝内网域名与私网 IP）。
func vaultValidatePublicArticleURL(rawURL string) (*url.URL, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("链接不能为空")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("链接格式无效: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, errors.New("仅支持 http / https 网页链接")
	}
	if u.User != nil {
		return nil, errors.New("不允许在抓取链接中携带账号密码")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return nil, errors.New("链接缺少主机名")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".lan") {
		return nil, errors.New("安全拦截：禁止抓取本机或局域网域名")
	}
	if ip := net.ParseIP(host); ip != nil && !vaultIsPublicIP(ip) {
		return nil, errors.New("安全拦截：禁止抓取内网、回环或云元数据 IP")
	}
	return u, nil
}

func vaultNewSafeArticleHTTPClient() *http.Client {
	if vaultArticleHTTPClientOverride != nil {
		return vaultArticleHTTPClientOverride
	}
	baseDialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 15 * time.Second,
	}
	tr := &http.Transport{
		Proxy:                 nil, // 显式禁用环境代理，防止借道代理绕过直连 IP 校验
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			// 先解析目标所有 IP，校验全部安全后直连已验证 IP，彻底杜绝 DNS 重绑定；
			// 字面 IP 严格走 vaultIsPublicIP，合法公网域名 DNS 结果额外兼容透明代理 Fake-IP（198.18.0.0/15）
			if ip := net.ParseIP(host); ip != nil {
				if !vaultIsPublicIP(ip) {
					return nil, errors.New("安全拦截：目标 IP 非公网地址")
				}
				return baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("域名解析失败: %v", err)
			}
			var chosen net.IP
			for _, ipa := range ips {
				if !vaultIsDialableArticleIP(ipa.IP, true) {
					return nil, fmt.Errorf("安全拦截：域名 %s 解析包含非公网地址", host)
				}
				if chosen == nil {
					chosen = ipa.IP
				}
			}
			return baseDialer.DialContext(ctx, network, net.JoinHostPort(chosen.String(), port))
		},
	}
	return &http.Client{
		Timeout:   vaultArticleFetchTimeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("重定向次数过多（上限 3 次）")
			}
			if _, err := vaultValidatePublicArticleURL(req.URL.String()); err != nil {
				return err
			}
			return nil
		},
	}
}

func vaultExtractMetaAttr(tag, attr string) string {
	re := regexp.MustCompile(`(?i)\b` + attr + `\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	m := re.FindStringSubmatch(tag)
	if len(m) < 4 {
		return ""
	}
	for _, g := range m[1:] {
		if g != "" {
			return strings.TrimSpace(html.UnescapeString(g))
		}
	}
	return ""
}

// vaultExtractReadableHTML 纯 Go 从 HTML 提取标题、摘要与可读正文（零外部重依赖）。
func vaultExtractReadableHTML(raw []byte) (title, description, text string) {
	s := string(raw)
	if m := vaultHTMLTitleRe.FindStringSubmatch(s); len(m) >= 2 {
		title = strings.TrimSpace(html.UnescapeString(vaultMultiSpaceRe.ReplaceAllString(vaultHTMLTagRe.ReplaceAllString(m[1], ""), " ")))
	}
	for _, mt := range vaultHTMLMetaTagRe.FindAllString(s, 40) {
		prop := strings.ToLower(vaultExtractMetaAttr(mt, "property"))
		name := strings.ToLower(vaultExtractMetaAttr(mt, "name"))
		content := vaultExtractMetaAttr(mt, "content")
		if content == "" {
			continue
		}
		if (prop == "og:title" || name == "twitter:title") && title == "" {
			title = content
		}
		if (prop == "og:description" || name == "description" || name == "twitter:description") && description == "" {
			description = content
		}
	}

	cleaned := vaultHTMLCommentRe.ReplaceAllString(s, " ")
	cleaned = vaultHTMLNoiseRe.ReplaceAllString(cleaned, "\n")
	cleaned = vaultHTMLBlockEndRe.ReplaceAllString(cleaned, "\n")
	cleaned = vaultHTMLTagRe.ReplaceAllString(cleaned, " ")
	cleaned = html.UnescapeString(cleaned)

	lines := strings.Split(strings.ReplaceAll(cleaned, "\r\n", "\n"), "\n")
	kept := make([]string, 0, len(lines))
	for _, ln := range lines {
		ln = strings.TrimSpace(vaultMultiSpaceRe.ReplaceAllString(ln, " "))
		if ln == "" {
			continue
		}
		kept = append(kept, ln)
	}
	body := strings.Join(kept, "\n")
	body = vaultMultiBlankRe.ReplaceAllString(body, "\n\n")
	body = vaultTruncateRunes(strings.TrimSpace(body), vaultArticleMaxExtractRunes)
	if description != "" && !strings.Contains(body, description) && len([]rune(body)) < 400 {
		if body != "" {
			body = description + "\n\n" + body
		} else {
			body = description
		}
	}
	return vaultTruncateRunes(title, 140), vaultTruncateRunes(description, 300), body
}

var vaultXStatusPathRe = regexp.MustCompile(`^/([A-Za-z0-9_]{1,40}|i/web)/status/([0-9]{5,25})(?:/.*)?$`)

func vaultParseXStatusURL(u *url.URL) (user, statusID string, ok bool) {
	if u == nil {
		return "", "", false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	switch host {
	case "x.com", "www.x.com", "mobile.x.com",
		"twitter.com", "www.twitter.com", "mobile.twitter.com",
		"fxtwitter.com", "vxtwitter.com", "fixupx.com", "fixvx.com":
	default:
		return "", "", false
	}
	m := vaultXStatusPathRe.FindStringSubmatch(u.Path)
	if len(m) != 3 {
		return "", "", false
	}
	usr := m[1]
	if strings.EqualFold(usr, "i/web") {
		usr = "i"
	}
	return usr, m[2], true
}

// vaultFetchXStatusArticle 通过 api.fxtwitter.com 提取 X/Twitter 推文正文、引用推文与 X Article 长文内容。
func vaultFetchXStatusArticle(ctx context.Context, user, statusID string) (title, text string, err error) {
	endpoint := fmt.Sprintf("https://api.fxtwitter.com/%s/status/%s", user, statusID)
	reqCtx, cancel := context.WithTimeout(ctx, vaultArticleFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "HomeVaultBot/2.31 (+https://github.com/Xiaoxusheng/server-status)")
	req.Header.Set("Accept", "application/json")

	client := vaultNewSafeArticleHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("抓取 X 帖子失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("X 帖子抓取返回 HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, vaultArticleMaxFetchBytes))
	if err != nil {
		return "", "", fmt.Errorf("读取 X 帖子响应失败: %w", err)
	}

	type fxTweet struct {
		URL       string `json:"url"`
		Text      string `json:"text"`
		CreatedAt string `json:"created_at"`
		Author    struct {
			Name       string `json:"name"`
			ScreenName string `json:"screen_name"`
		} `json:"author"`
		Article *struct {
			Title       string `json:"title"`
			PreviewText string `json:"preview_text"`
			Content     *struct {
				Blocks []struct {
					Text string `json:"text"`
				} `json:"blocks"`
			} `json:"content"`
		} `json:"article"`
		Quote *struct {
			URL    string `json:"url"`
			Text   string `json:"text"`
			Author struct {
				Name       string `json:"name"`
				ScreenName string `json:"screen_name"`
			} `json:"author"`
		} `json:"quote"`
		Media *struct {
			Photos []struct {
				URL     string `json:"url"`
				AltText string `json:"altText"`
			} `json:"photos"`
			Videos []struct {
				URL          string  `json:"url"`
				ThumbnailURL string  `json:"thumbnail_url"`
				Duration     float64 `json:"duration"`
			} `json:"videos"`
		} `json:"media"`
	}
	var payload struct {
		Code    int      `json:"code"`
		Message string   `json:"message"`
		Tweet   *fxTweet `json:"tweet"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", "", fmt.Errorf("解析 X 帖子 JSON 失败: %w", err)
	}
	if payload.Tweet == nil {
		return "", "", errors.New("未解析到 X 推文内容")
	}
	tw := payload.Tweet
	authorLabel := strings.TrimSpace(tw.Author.Name)
	if tw.Author.ScreenName != "" {
		if authorLabel != "" {
			authorLabel += " (@" + tw.Author.ScreenName + ")"
		} else {
			authorLabel = "@" + tw.Author.ScreenName
		}
	}

	var sections []string
	if authorLabel != "" {
		meta := "作者：" + authorLabel
		if strings.TrimSpace(tw.CreatedAt) != "" {
			meta += " · 发布时间：" + strings.TrimSpace(tw.CreatedAt)
		}
		sections = append(sections, meta)
	}
	tweetText := strings.TrimSpace(tw.Text)
	if tweetText != "" {
		sections = append(sections, tweetText)
	}

	var artTitle string
	if tw.Article != nil {
		artTitle = strings.TrimSpace(tw.Article.Title)
		var artLines []string
		if tw.Article.Content != nil {
			for _, b := range tw.Article.Content.Blocks {
				if line := strings.TrimSpace(b.Text); line != "" {
					artLines = append(artLines, line)
				}
			}
		}
		if len(artLines) > 0 {
			header := "【X 长文正文】"
			if artTitle != "" {
				header = "【X 长文：" + artTitle + "】"
			}
			sections = append(sections, header+"\n"+strings.Join(artLines, "\n\n"))
		} else if p := strings.TrimSpace(tw.Article.PreviewText); p != "" {
			sections = append(sections, "【X 长文摘要】\n"+p)
		}
	}

	if tw.Quote != nil && strings.TrimSpace(tw.Quote.Text) != "" {
		qAuthor := strings.TrimSpace(tw.Quote.Author.ScreenName)
		if qAuthor != "" {
			qAuthor = "@" + qAuthor
		}
		sections = append(sections, fmt.Sprintf("【引用推文 %s】\n%s", qAuthor, strings.TrimSpace(tw.Quote.Text)))
	}

	if tw.Media != nil && len(tw.Media.Photos) > 0 {
		var photoLines []string
		for i, ph := range tw.Media.Photos {
			if i >= 4 {
				break
			}
			line := ph.URL
			if alt := strings.TrimSpace(ph.AltText); alt != "" {
				line = alt + " (" + ph.URL + ")"
			}
			if line != "" {
				photoLines = append(photoLines, "- "+line)
			}
		}
		if len(photoLines) > 0 {
			sections = append(sections, "【附带图片】\n"+strings.Join(photoLines, "\n"))
		}
	}
	if tw.Media != nil && len(tw.Media.Videos) > 0 {
		var videoLines []string
		for i, vd := range tw.Media.Videos {
			if i >= 2 {
				break
			}
			line := strings.TrimSpace(vd.URL)
			if line == "" {
				line = strings.TrimSpace(vd.ThumbnailURL)
			}
			if line != "" {
				if vd.Duration > 0 {
					line = fmt.Sprintf("时长 %.0fs · %s", vd.Duration, line)
				}
				videoLines = append(videoLines, "- "+line)
			}
		}
		if len(videoLines) > 0 {
			sections = append(sections, "【附带视频】\n"+strings.Join(videoLines, "\n"))
		}
	}

	body := vaultTruncateRunes(strings.TrimSpace(strings.Join(sections, "\n\n")), vaultArticleMaxExtractRunes)
	if body == "" {
		return "", "", errors.New("X 推文正文为空")
	}

	switch {
	case artTitle != "":
		title = "X 长文：" + artTitle
	case tweetText != "":
		firstLine := strings.TrimSpace(strings.Split(strings.ReplaceAll(tweetText, "\r\n", "\n"), "\n")[0])
		if tw.Author.ScreenName != "" {
			title = fmt.Sprintf("X @%s：%s", tw.Author.ScreenName, vaultTruncateRunes(firstLine, 44))
		} else {
			title = vaultTruncateRunes(firstLine, 60)
		}
	default:
		title = "X 推文 " + authorLabel
	}
	return vaultTruncateRunes(title, 140), body, nil
}

// vaultFetchReadableArticle 安全抓取公网文章标题与正文文本（自动识别 X/Twitter 帖子与长文）。
func vaultFetchReadableArticle(ctx context.Context, rawURL string) (title, text string, err error) {
	u, err := vaultValidatePublicArticleURL(rawURL)
	if err != nil {
		return "", "", err
	}
	if xUser, xID, isX := vaultParseXStatusURL(u); isX {
		return vaultFetchXStatusArticle(ctx, xUser, xID)
	}
	reqCtx, cancel := context.WithTimeout(ctx, vaultArticleFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; HomeVaultBot/2.31; +https://github.com/Xiaoxusheng/server-status)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,text/plain,text/markdown;q=0.9,*/*;q=0.5")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")

	client := vaultNewSafeArticleHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("抓取网页失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", fmt.Errorf("目标网页返回 HTTP %d", resp.StatusCode)
	}
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if ct != "" && !strings.Contains(ct, "text/") && !strings.Contains(ct, "html") && !strings.Contains(ct, "xml") && !strings.Contains(ct, "json") {
		return "", "", fmt.Errorf("不支持的网页内容类型: %s", ct)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, vaultArticleMaxFetchBytes))
	if err != nil {
		return "", "", fmt.Errorf("读取网页正文失败: %w", err)
	}
	if len(raw) == 0 {
		return "", "", errors.New("网页正文为空")
	}
	if strings.Contains(ct, "text/plain") || strings.Contains(ct, "text/markdown") {
		txt := vaultTruncateRunes(strings.TrimSpace(string(raw)), vaultArticleMaxExtractRunes)
		return "", txt, nil
	}
	t, _, body := vaultExtractReadableHTML(raw)
	return t, body, nil
}

// ==================== 2. 截图魔数校验与多模态 Base64 编码 ====================

var vaultAllowedImageMimes = map[string]bool{
	"image/png":  true,
	"image/jpeg": true,
	"image/webp": true,
	"image/gif":  true,
}

// vaultValidateImageUpload 校验上传截图大小（<=5MB）与真实魔数白名单（PNG/JPEG/WebP/GIF），返回标准 data URL。
func vaultValidateImageUpload(rawBytes []byte, base64Str string) (mimeType, dataURL string, sizeBytes int, err error) {
	data := rawBytes
	if len(data) == 0 && strings.TrimSpace(base64Str) != "" {
		s := strings.TrimSpace(base64Str)
		// 兼容完整 data:image/png;base64,xxxx 与纯 base64 字符串（iOS 快捷指令默认输出可能带换行）
		if strings.HasPrefix(strings.ToLower(s), "data:") {
			if comma := strings.IndexByte(s, ','); comma > 0 {
				s = s[comma+1:]
			}
		}
		s = strings.NewReplacer("\r", "", "\n", "", " ", "").Replace(s)
		// 先粗略拦截超大 base64 避免无效解码分配
		if len(s) > ((vaultQuickMaxImageBytes*4)/3 + 1024) {
			return "", "", 0, errors.New("图片体积超过 5MB 上限，请适当压缩后重试")
		}
		decoded, derr := base64.StdEncoding.DecodeString(s)
		if derr != nil {
			decoded, derr = base64.RawStdEncoding.DecodeString(s)
			if derr != nil {
				return "", "", 0, errors.New("图片 Base64 编码无效")
			}
		}
		data = decoded
	}
	if len(data) == 0 {
		return "", "", 0, nil
	}
	if len(data) > vaultQuickMaxImageBytes {
		return "", "", 0, errors.New("图片体积超过 5MB 上限，请适当压缩后重试")
	}
	detected := strings.ToLower(strings.TrimSpace(http.DetectContentType(data)))
	if !vaultAllowedImageMimes[detected] {
		return "", "", 0, fmt.Errorf("仅支持 PNG / JPEG / WebP / GIF 图片，当前检测到: %s", detected)
	}
	encoded := base64.StdEncoding.EncodeToString(data)
	return detected, "data:" + detected + ";base64," + encoded, len(data), nil
}

// ==================== 3. 单条收件箱定向蒸馏（支持多模态截图 + 自动 [[slug]] 互链） ====================

// DistillSingleInboxItem 针对刚采集的单条收件箱（可附带内存中的截图 dataURL）执行定向 AI 蒸馏，
// 生成带规范 slug、中英文别名与 [[相关记忆]] 互链的待审卡片，等待用户在面板一键批准入库。
func (s *VaultStore) DistillSingleInboxItem(ctx context.Context, inboxID, actorName string, imageDataURLs []string) (*VaultDistillRunResult, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("vault store 未初始化")
	}
	cfg := s.GetDistillConfig()
	if !cfg.Enabled || strings.TrimSpace(cfg.APIBase) == "" || strings.TrimSpace(cfg.Model) == "" {
		return nil, fmt.Errorf("%w: AI 自动蒸馏尚未启用", vaultErrInvalidArg)
	}
	item, err := s.GetCaptureInboxItem(inboxID)
	if err != nil {
		return nil, err
	}

	existingIndex := make([]string, 0, 50)
	existingMap := make(map[string]*VaultMemory)
	if mems, merr := s.ListMemoriesByOptions(VaultMemoryListOpts{Status: "active", Limit: 120}); merr == nil {
		for i := range mems {
			m := mems[i]
			existingMap[strings.ToLower(m.Slug)] = &m
			if len(existingIndex) < 50 {
				existingIndex = append(existingIndex, fmt.Sprintf("- %s (%s): %s", m.Slug, m.Category, vaultTruncateRunes(m.Title, 44)))
			}
		}
	}

	sysPrompt := `你是严谨的工程知识库蒸馏助手。用户刚通过手机随手记、iOS 快捷指令或浏览器书签采集了一条技术文章/长截图/笔记，请将其提炼为可直接入库的高信噪比结构化记忆提案。
要求：
1. 如果附带了图片/长截图，请完整准确地读取图中全部文字、架构流程、命令参数与核心结论，切勿遗漏关键信息。
2. 严禁包含任何明文密码、API Key、Token 或私钥。
3. 对照「已有活跃记忆索引」：
   - 若内容属于已有记忆的增量补充，operation 选 "append" 并复用该 target_slug；
   - 若为全新干货/教程/方案，operation 选 "create" 并拟规范的英文小写短横线 target_slug；
   - 正文中凡提到与索引中已有记忆相关的主题，务必自然使用 [[slug]] 双向链接（例如 [[project-architecture]]），帮助知识图谱自动连线！
4. 必须给出 2~4 个中英文检索别名（aliases），便于后续任意 Agent 用中文或英文关键词一次搜中。
5. 仅输出严格 JSON，格式如下：
{"proposals":[{"target_slug":"topic-xxx","operation":"create|append|update","title":"简洁中文标题","category":"project|server|network|command|preference|note","tags":["标签1","标签2"],"aliases":["中文关键词","english-keyword"],"summary":"一句话检索摘要","content":"精炼 Markdown 正文（含核心要点、实操步骤/命令、参考来源与 [[相关记忆]] 互链）","rationale":"为什么值得沉淀的一句话理由","source_ids":["` + item.ID + `"]}]}`

	userPrompt := fmt.Sprintf("【已有活跃记忆索引（共 %d 条，正文可按需插入 [[slug]] 互链）】\n%s\n\n【本次随手采集素材 %s】\n项目/分类：%s\n来源：%s\n时间：%s\n文字内容：\n%s",
		len(existingIndex),
		strings.Join(existingIndex, "\n"),
		item.ID, item.Project, item.SourceAgent, item.CreatedAt,
		vaultTruncateRunes(strings.TrimSpace(item.Summary), 5500),
	)
	if len(imageDataURLs) > 0 {
		userPrompt += fmt.Sprintf("\n\n（已附带 %d 张手机截图/长图，请结合图片视觉内容一并提炼）", len(imageDataURLs))
	}

	now := vaultNowUTC()
	llmRaw, err := s.callDistillLLMWithImages(ctx, cfg, sysPrompt, userPrompt, imageDataURLs)
	if err != nil && len(imageDataURLs) > 0 && strings.Contains(err.Error(), "HTTP 400") && len([]rune(strings.TrimSpace(item.Summary))) >= 30 {
		// 若当前配置的 LLM 模型不支持多模态图像输入，自动降级为纯文本蒸馏，避免丢失已抓取的文章正文
		log.Printf("⚠️ 多模态视觉蒸馏返回 400，降级纯文本重试 (%s): %v", item.ID, err)
		llmRaw, err = s.callDistillLLMWithImages(ctx, cfg, sysPrompt, userPrompt+"\n\n[注：当前模型暂不支持图像输入，请仅基于以上文本提炼]", nil)
	}
	if err != nil {
		_ = s.SetMeta(vaultMetaDistillLastAt, now)
		_ = s.SetMeta(vaultMetaDistillLastStatus, "随手记蒸馏失败: "+vaultTruncateRunes(err.Error(), 160))
		return nil, err
	}

	rawItems, err := parseDistillLLMItems(llmRaw)
	if err != nil {
		_ = s.SetMeta(vaultMetaDistillLastAt, now)
		_ = s.SetMeta(vaultMetaDistillLastStatus, "随手记蒸馏解析失败: "+err.Error())
		return nil, err
	}

	created := make([]VaultDistillProposal, 0, len(rawItems))
	skipped := 0
	s.mu.Lock()
	for _, rawIt := range rawItems {
		if len(created) >= 3 {
			skipped++
			continue
		}
		content := strings.TrimSpace(rawIt.Content)
		title := strings.TrimSpace(rawIt.Title)
		if content == "" || title == "" {
			skipped++
			continue
		}
		if vaultContainsPrivateKey(content) || vaultContainsPrivateKey(rawIt.Summary) || vaultContainsPrivateKey(title) {
			skipped++
			continue
		}
		slug := vaultNormalizeDistillSlug(rawIt.TargetSlug)
		op := strings.ToLower(strings.TrimSpace(rawIt.Operation))
		if op != "create" && op != "append" && op != "update" {
			op = "create"
		}
		if _, exists := existingMap[strings.ToLower(slug)]; exists {
			if op == "create" {
				op = "append"
			}
		} else {
			op = "create"
		}
		cat := strings.ToLower(strings.TrimSpace(rawIt.Category))
		if !vaultValidCategory[cat] {
			cat = "note"
		}
		// 强制绑定来源 inboxID，确保管理员在面板一键「批准入库」时自动把该随手记条目流转为 promoted
		prop := VaultDistillProposal{
			ID:         vaultRandomID("dst"),
			SourceType: "quick_ingest",
			SourceIDs:  []string{item.ID},
			TargetSlug: slug,
			Operation:  op,
			Title:      vaultTruncateRunes(title, 120),
			Category:   cat,
			Tags:       vaultNormalizeTags(rawIt.Tags),
			Aliases:    vaultNormalizeTags(rawIt.Aliases),
			Summary:    vaultTruncateRunes(strings.TrimSpace(rawIt.Summary), 320),
			Content:    content,
			Rationale:  vaultTruncateRunes(strings.TrimSpace(rawIt.Rationale), 400),
			Status:     "pending",
			CreatedAt:  now,
			UpdatedAt:  now,
		}
		_, ierr := s.db.Exec(`
			INSERT INTO vault_distill_proposals (
				id, source_type, source_ids_json, target_slug, operation,
				title, category, tags_json, aliases_json, summary, content, rationale,
				status, reviewed_by, review_note, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '', '', ?, ?)`,
			prop.ID, prop.SourceType, vaultMarshalJSON(prop.SourceIDs, "[]"), prop.TargetSlug, prop.Operation,
			prop.Title, prop.Category, vaultMarshalJSON(prop.Tags, "[]"), vaultMarshalJSON(prop.Aliases, "[]"),
			prop.Summary, prop.Content, prop.Rationale, prop.CreatedAt, prop.UpdatedAt,
		)
		if ierr != nil {
			skipped++
			continue
		}
		created = append(created, prop)
	}
	s.mu.Unlock()

	msg := fmt.Sprintf("随手记已蒸馏出 %d 张待审卡片", len(created))
	_ = s.SetMeta(vaultMetaDistillLastAt, now)
	_ = s.SetMeta(vaultMetaDistillLastStatus, msg)
	if len(created) > 0 {
		vaultEventsHub.publishChange("distill", "run", created[0].ID, created[0].TargetSlug, "system", actorName)
	}
	return &VaultDistillRunResult{
		Source:       "quick_ingest",
		InputCount:   1,
		CreatedCount: len(created),
		SkippedCount: skipped,
		Proposals:    created,
		Message:      msg,
	}, nil
}

// ==================== 4. 统一随手记入库与蒸馏编排 ====================

// VaultQuickIngestRequest 随手记 / iOS 快捷指令 / 浏览器书签统一入参
type VaultQuickIngestRequest struct {
	Project     string `json:"project"`
	Title       string `json:"title"`
	URL         string `json:"url"`
	Summary     string `json:"summary"`
	FetchURL    *bool  `json:"fetch_url,omitempty"`    // 默认 true
	AutoDistill *bool  `json:"auto_distill,omitempty"` // 默认 true
	SyncDistill bool   `json:"sync_distill,omitempty"` // 默认 false（异步派发，防止手机快捷指令超时）
	ImageBase64 string `json:"image_base64,omitempty"`
	ImageMime   string `json:"image_mime,omitempty"`
	ImageBytes  []byte `json:"-"`
	ImageName   string `json:"-"`
}

// VaultQuickIngestResult 随手记采集与派发蒸馏响应
type VaultQuickIngestResult struct {
	ID             string                 `json:"id"`
	InboxItem      *VaultCaptureInboxItem `json:"inbox_item"`
	FetchedTitle   string                 `json:"fetched_title,omitempty"`
	FetchedChars   int                    `json:"fetched_chars,omitempty"`
	FetchError     string                 `json:"fetch_error,omitempty"`
	HasImage       bool                   `json:"has_image,omitempty"`
	ImageMime      string                 `json:"image_mime,omitempty"`
	ImageBytes     int                    `json:"image_bytes,omitempty"`
	DistillEnabled bool                   `json:"distill_enabled"`
	DistillQueued  bool                   `json:"distill_queued"`
	DistillResult  *VaultDistillRunResult `json:"distill_result,omitempty"`
	DistillError   string                 `json:"distill_error,omitempty"`
	Message        string                 `json:"message"`
}

// HandleQuickIngest 统一处理随手记提交：校验图片 → 可选抓取网页正文 → 先落收件箱 → 可选派发 AI 自动蒸馏。
func (s *VaultStore) HandleQuickIngest(ctx context.Context, in VaultQuickIngestRequest, sourceAgent, actorType, actorName string) (*VaultQuickIngestResult, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("vault store 未初始化")
	}
	fetchURL := true
	if in.FetchURL != nil {
		fetchURL = *in.FetchURL
	}
	autoDistill := true
	if in.AutoDistill != nil {
		autoDistill = *in.AutoDistill
	}

	title := strings.TrimSpace(in.Title)
	rawURL := strings.TrimSpace(in.URL)
	userNote := strings.TrimSpace(in.Summary)
	project := strings.TrimSpace(in.Project)

	// 兼容 iOS 快捷指令单分支「如果」未命中时将原 URL 透传到「如果的结果」的特性：
	// 当已提供 url 且 image_base64 恰好为同一链接或 http(s):// 网址时，自动忽略而非误判为损坏 Base64
	if rawURL != "" && len(in.ImageBytes) == 0 {
		imgTrim := strings.TrimSpace(in.ImageBase64)
		lowerImg := strings.ToLower(imgTrim)
		if imgTrim == rawURL || strings.HasPrefix(lowerImg, "http://") || strings.HasPrefix(lowerImg, "https://") {
			in.ImageBase64 = ""
		}
	}

	// 1. 校验截图（如有）
	imgMime, imgDataURL, imgBytes, err := vaultValidateImageUpload(in.ImageBytes, in.ImageBase64)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", vaultErrInvalidArg, err.Error())
	}

	if title == "" && rawURL == "" && userNote == "" && imgDataURL == "" {
		return nil, fmt.Errorf("%w: 请至少提供网页链接、截图或文字内容之一", vaultErrInvalidArg)
	}

	// 2. 若提交了公网链接且启用自动抓取，提取标题与正文（抓取失败不阻塞入箱）
	var fetchedTitle, fetchedText, fetchErrMsg string
	if rawURL != "" && fetchURL {
		ft, ftxt, ferr := vaultFetchReadableArticle(ctx, rawURL)
		if ferr != nil {
			fetchErrMsg = ferr.Error()
		} else {
			fetchedTitle = ft
			fetchedText = ftxt
			if title == "" && fetchedTitle != "" {
				title = fetchedTitle
			}
		}
	}

	// 3. 拼装收件箱文本（严禁将几 MB 的 Base64 图片原文写进 SQLite）
	var parts []string
	if title != "" {
		parts = append(parts, "标题："+title)
	}
	if rawURL != "" {
		parts = append(parts, "来源："+rawURL)
	}
	if imgDataURL != "" {
		imgInfo := fmt.Sprintf("附带截图：%s（%.1f KB）", imgMime, float64(imgBytes)/1024.0)
		if strings.TrimSpace(in.ImageName) != "" {
			imgInfo += " · " + vaultTruncateRunes(strings.TrimSpace(in.ImageName), 60)
		}
		parts = append(parts, imgInfo)
	}
	if userNote != "" {
		parts = append(parts, "备注：\n"+userNote)
	}
	if fetchedText != "" {
		parts = append(parts, "【自动抓取正文】\n"+fetchedText)
	} else if fetchErrMsg != "" {
		parts = append(parts, "【正文抓取提示】"+fetchErrMsg)
	}

	body := strings.Join(parts, "\n\n")
	if vaultContainsPrivateKey(body) {
		return nil, fmt.Errorf("%w: 检测到私钥内容，已拒绝写入收件箱", vaultErrInvalidArg)
	}

	hookEv := "QuickCapture"
	if imgDataURL != "" && rawURL != "" {
		hookEv = "QuickIngest(URL+Image)"
	} else if imgDataURL != "" {
		hookEv = "QuickIngest(Image)"
	} else if rawURL != "" {
		hookEv = "QuickIngest(URL)"
	}

	item, err := s.CreateCaptureInboxItem(VaultCaptureInboxItem{
		SourceAgent: sourceAgent,
		Project:     project,
		HookEvent:   hookEv,
		Summary:     body,
	})
	if err != nil {
		return nil, err
	}

	res := &VaultQuickIngestResult{
		ID:           item.ID,
		InboxItem:    item,
		FetchedTitle: fetchedTitle,
		FetchedChars: len([]rune(fetchedText)),
		FetchError:   fetchErrMsg,
		HasImage:     imgDataURL != "",
		ImageMime:    imgMime,
		ImageBytes:   imgBytes,
	}

	// 4. 自动派发 AI 蒸馏待审队列
	cfg := s.GetDistillConfig()
	res.DistillEnabled = cfg.Enabled && strings.TrimSpace(cfg.APIBase) != "" && strings.TrimSpace(cfg.Model) != ""
	var imgs []string
	if imgDataURL != "" {
		imgs = []string{imgDataURL}
	}

	if autoDistill && res.DistillEnabled {
		if in.SyncDistill {
			dRes, derr := s.DistillSingleInboxItem(ctx, item.ID, actorName, imgs)
			if derr != nil {
				res.DistillError = derr.Error()
			} else {
				res.DistillResult = dRes
				res.DistillQueued = true
			}
		} else {
			res.DistillQueued = true
			inboxID := item.ID
			go func() {
				defer func() {
					if r := recover(); r != nil {
						log.Printf("⚠️ 随手记异步蒸馏 panic 恢复 (%s): %v", inboxID, r)
					}
				}()
				bgCtx, cancel := context.WithTimeout(context.Background(), vaultQuickAsyncDistillLimit)
				defer cancel()
				if dRes, derr := s.DistillSingleInboxItem(bgCtx, inboxID, actorName, imgs); derr != nil {
					log.Printf("⚠️ 随手记异步蒸馏失败 (%s): %v", inboxID, derr)
				} else {
					log.Printf("✨ 随手记异步蒸馏完成 (%s): %s", inboxID, dRes.Message)
				}
			}()
		}
	}

	switch {
	case res.DistillResult != nil && res.DistillResult.CreatedCount > 0:
		res.Message = fmt.Sprintf("已存入收件箱并生成 %d 张 AI 待审卡片，打开面板点击「批准入库」即可全线生效", res.DistillResult.CreatedCount)
	case res.DistillQueued:
		res.Message = "已存入收件箱并派发 AI 自动蒸馏队列，回电脑打开面板点「批准入库」即可生效"
	case autoDistill && !res.DistillEnabled:
		res.Message = "已存入收件箱（尚未启用 AI 自动蒸馏，可在面板「收件箱 → 蒸馏配置」中开启）"
	default:
		res.Message = "已存入待提炼收件箱"
	}
	return res, nil
}

// ==================== 5. HTTP 请求解析与双通道处理器（Web 随手记 + iOS 快捷指令 Token） ====================

func parseOptionalBoolForm(raw string) *bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return nil
	}
	v := s == "1" || s == "true" || s == "yes" || s == "on"
	return &v
}

func vaultParseQuickIngestRequest(w http.ResponseWriter, r *http.Request) (*VaultQuickIngestRequest, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, vaultQuickMaxBodyBytes)
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(6 << 20); err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "上传内容超过 8MB 限制")
				return nil, false
			}
			writeJSONError(w, http.StatusBadRequest, "表单格式解析失败: "+err.Error())
			return nil, false
		}
		req := &VaultQuickIngestRequest{
			Project:     r.FormValue("project"),
			Title:       r.FormValue("title"),
			URL:         r.FormValue("url"),
			Summary:     r.FormValue("summary"),
			FetchURL:    parseOptionalBoolForm(r.FormValue("fetch_url")),
			AutoDistill: parseOptionalBoolForm(r.FormValue("auto_distill")),
			SyncDistill: strings.EqualFold(strings.TrimSpace(r.FormValue("sync_distill")), "true") || r.FormValue("sync_distill") == "1",
			ImageBase64: r.FormValue("image_base64"),
		}
		if req.Summary == "" {
			req.Summary = r.FormValue("text")
		}
		if fh, hdr, err := r.FormFile("image"); err == nil {
			defer fh.Close()
			imgBytes, rerr := io.ReadAll(io.LimitReader(fh, vaultQuickMaxImageBytes+1))
			if rerr != nil {
				writeJSONError(w, http.StatusBadRequest, "读取上传图片失败")
				return nil, false
			}
			if len(imgBytes) > vaultQuickMaxImageBytes {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "图片体积超过 5MB 上限")
				return nil, false
			}
			req.ImageBytes = imgBytes
			if hdr != nil {
				req.ImageName = hdr.Filename
			}
		}
		return req, true
	}

	var req VaultQuickIngestRequest
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&req); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "请求体超过 8MB 限制")
			return nil, false
		}
		writeJSONError(w, http.StatusBadRequest, "JSON 格式错误: "+err.Error())
		return nil, false
	}
	return &req, true
}

// vaultQuickCaptureInboxHandler Web 随手记提交入口（支持 JSON 与 multipart 截图上传 + 自动抓取 + AI 蒸馏）
func vaultQuickCaptureInboxHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	if !vaultRequireStore(w) {
		return
	}
	req, ok := vaultParseQuickIngestRequest(w, r)
	if !ok {
		return
	}
	user, ip := vaultWebActor(r)
	res, err := vaultStore.HandleQuickIngest(r.Context(), *req, "quick-capture:"+user, "web_user", user)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	detail := fmt.Sprintf("id=%s fetched=%d img=%v distill=%v", res.ID, res.FetchedChars, res.HasImage, res.DistillQueued)
	vaultStore.RecordAccessLog("web_user", user, ip, "inbox.quick_capture", "inbox", res.InboxItem.Project, "allow", detail, false)
	writeJSON(w, http.StatusOK, res.Message, res)
}

// vaultAgentQuickIngestHandler iOS 快捷指令 / 外部脚本专用随手记入口（Bearer Agent Token，需 memory:write 权限）
func vaultAgentQuickIngestHandler(w http.ResponseWriter, r *http.Request) {
	if !vaultRequireStore(w) {
		return
	}
	tok := vaultTokenFromContext(r.Context())
	if tok == nil {
		writeJSONError(w, http.StatusUnauthorized, "缺少有效 Agent 令牌")
		return
	}
	ip := getClientIP(r)
	if !tok.HasScope("memory:write") {
		vaultStore.RecordAccessLog("agent_token", tok.Name, ip, "inbox.quick_ingest", "inbox", "", "deny", "missing_scope_memory_write", true)
		writeJSONError(w, http.StatusForbidden, "当前令牌缺少 memory:write 权限")
		return
	}
	req, ok := vaultParseQuickIngestRequest(w, r)
	if !ok {
		return
	}
	res, err := vaultStore.HandleQuickIngest(r.Context(), *req, "shortcut:"+tok.Name, "agent_token", tok.Name)
	if err != nil {
		vaultWriteStoreError(w, err)
		return
	}
	target := res.InboxItem.Project
	if target == "" {
		target = res.FetchedTitle
	}
	if target == "" {
		target = res.ID
	}
	detail := fmt.Sprintf("id=%s fetched=%d img=%v distill=%v", res.ID, res.FetchedChars, res.HasImage, res.DistillQueued)
	vaultStore.RecordAccessLog("agent_token", tok.Name, ip, "inbox.quick_ingest", "inbox", target, "allow", detail, false)
	writeJSON(w, http.StatusOK, res.Message, res)
}

func vaultQuickCapturePageHandler(w http.ResponseWriter, r *http.Request) {
	recordAccess(r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(vaultQuickCaptureHTML))
}

const vaultQuickCaptureHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
<title>Home-Vault 随手记 · 链接与截图自动蒸馏</title>
<style>
  :root {
    --bg:#f5f7fa; --card:#ffffff; --subtle:#f8fafc; --fg:#0f172a; --fg2:#334155;
    --muted:#64748b; --bd:#e2e8f0; --accent:#1677ff; --accent-hover:#0958d9;
    --ok:#16a34a; --ok-bg:#f0fdf4; --ok-bd:#bbf7d0; --err:#dc2626; --err-bg:#fef2f2;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg:#0b1120; --card:#111827; --subtle:#172033; --fg:#f1f5f9; --fg2:#cbd5e1;
      --muted:#94a3b8; --bd:#1e293b; --accent:#3b82f6; --accent-hover:#2563eb;
      --ok:#4ade80; --ok-bg:rgba(34,197,94,0.1); --ok-bd:rgba(34,197,94,0.3); --err:#f87171; --err-bg:rgba(239,68,68,0.12);
    }
  }
  * { box-sizing: border-box; }
  body {
    margin:0; padding:16px 14px 32px; background:var(--bg); color:var(--fg);
    font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
  }
  .wrap {
    max-width:580px; margin:0 auto; background:var(--card);
    border:1px solid var(--bd); border-radius:10px; padding:18px;
    box-shadow:0 1px 3px rgba(15,23,42,.04);
  }
  .hd { display:flex; align-items:flex-start; justify-content:space-between; gap:10px; margin-bottom:14px; padding-bottom:12px; border-bottom:1px solid var(--bd); }
  .hd h1 { margin:0; font-size:16px; font-weight:600; letter-spacing:-0.01em; }
  .hd .sub { font-size:12px; color:var(--muted); margin-top:2px; }
  .hd a { color:var(--accent); text-decoration:none; font-size:12px; white-space:nowrap; padding:4px 8px; border:1px solid var(--bd); border-radius:6px; }
  .hd a:hover { border-color:var(--accent); }
  label { display:block; font-size:12px; font-weight:500; color:var(--fg2); margin:12px 0 5px; }
  input[type="text"], input[type="url"], textarea {
    width:100%; padding:9px 11px; border:1px solid var(--bd); border-radius:7px;
    background:var(--subtle); color:var(--fg); font:inherit; outline:none; transition:border-color .15s;
  }
  input[type="text"]:focus, input[type="url"]:focus, textarea:focus { border-color:var(--accent); background:var(--card); }
  textarea { min-height:110px; resize:vertical; }
  .grid2 { display:grid; grid-template-columns:1fr 1fr; gap:10px; }
  @media (max-width:520px) { .grid2 { grid-template-columns:1fr; gap:0; } }
  .upload-box {
    border:1.5px dashed var(--bd); border-radius:8px; padding:12px; background:var(--subtle);
    display:flex; flex-direction:column; gap:8px; cursor:pointer; transition:border-color .15s;
  }
  .upload-box:hover { border-color:var(--accent); }
  .upload-row { display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; }
  .upload-hint { font-size:12px; color:var(--muted); }
  .upload-btn { font-size:12px; color:var(--accent); font-weight:500; }
  .preview-wrap { display:none; align-items:center; gap:10px; padding-top:6px; border-top:1px solid var(--bd); }
  .preview-wrap.show { display:flex; }
  .preview-wrap img { width:56px; height:56px; object-fit:cover; border-radius:6px; border:1px solid var(--bd); }
  .preview-meta { flex:1; min-width:0; font-size:12px; color:var(--fg2); }
  .preview-meta small { display:block; color:var(--muted); }
  .clear-btn { background:transparent; border:1px solid var(--bd); color:var(--muted); padding:4px 8px; border-radius:5px; font-size:12px; cursor:pointer; }
  .switches { display:flex; flex-direction:column; gap:7px; margin-top:12px; padding:10px 12px; background:var(--subtle); border:1px solid var(--bd); border-radius:8px; }
  .sw { display:flex; align-items:center; gap:8px; margin:0; font-size:12.5px; color:var(--fg2); cursor:pointer; font-weight:400; }
  .sw input { width:15px; height:15px; accent-color:var(--accent); margin:0; }
  .actions { display:flex; gap:10px; margin-top:14px; align-items:center; }
  .submit-btn {
    flex:1; padding:10px 16px; border:none; border-radius:7px; background:var(--accent);
    color:#fff; font:inherit; font-weight:600; cursor:pointer; transition:background .15s;
  }
  .submit-btn:hover { background:var(--accent-hover); }
  .submit-btn:disabled { opacity:.6; cursor:not-allowed; }
  .result { display:none; margin-top:14px; padding:11px 12px; border-radius:8px; font-size:12.5px; line-height:1.6; }
  .result.ok { display:block; background:var(--ok-bg); border:1px solid var(--ok-bd); color:var(--fg); }
  .result.err { display:block; background:var(--err-bg); border:1px solid var(--err); color:var(--err); }
  .result a { color:var(--accent); font-weight:500; text-decoration:none; }
</style>
</head>
<body>
<div class="wrap">
  <div class="hd">
    <div>
      <h1>Home-Vault 随手记</h1>
      <div class="sub">丢进文章链接或手机长截图 → 自动抓取正文 / 视觉解读 → AI 蒸馏待审入库</div>
    </div>
    <a href="/vault.html#inbox">打开知识库 ↗</a>
  </div>
  <form id="f">
    <label for="url">文章 / 帖子链接（可选，自动抓正文）</label>
    <input id="url" type="url" placeholder="https://...（公众号 / 博客 / GitHub / 技术文档）">

    <label>截图 / 长图（可选，点击选图或直接 Ctrl+V 粘贴，上限 5MB）</label>
    <div class="upload-box" id="dropZone">
      <div class="upload-row">
        <span class="upload-hint">支持 PNG / JPEG / WebP，自动交给多模态 AI 解读干货</span>
        <span class="upload-btn">选择图片</span>
      </div>
      <input id="imgFile" type="file" accept="image/png,image/jpeg,image/webp,image/gif" style="display:none">
      <div class="preview-wrap" id="previewWrap">
        <img id="previewImg" alt="截图预览">
        <div class="preview-meta">
          <span id="previewName">screenshot.png</span>
          <small id="previewSize"></small>
        </div>
        <button type="button" class="clear-btn" id="clearImg">移除</button>
      </div>
    </div>

    <div class="grid2">
      <div>
        <label for="title">标题（可选，留空自动提取）</label>
        <input id="title" type="text" placeholder="一句话概括">
      </div>
      <div>
        <label for="project">关联项目 / 分类（可选）</label>
        <input id="project" type="text" placeholder="如 server-status / vps / 架构">
      </div>
    </div>

    <label for="summary">补充笔记 / 摘录（有链接或截图时可留空）</label>
    <textarea id="summary" placeholder="补充你的思考、重点命令或避坑结论；回电脑打开知识库点「批准入库」，所有 Agent 立即可搜..."></textarea>

    <div class="switches">
      <label class="sw"><input id="fetchUrl" type="checkbox" checked> <span>有链接时自动抓取网页正文（公网安全抓取）</span></label>
      <label class="sw"><input id="autoDistill" type="checkbox" checked> <span>自动送入 AI 蒸馏待审队列（拟好 slug、中英文别名与 [[互链]]）</span></label>
    </div>

    <div class="actions">
      <button id="btn" class="submit-btn" type="submit">存入 Home-Vault</button>
    </div>
    <div id="result" class="result"></div>
  </form>
</div>
<script>
(function(){
  var p = new URLSearchParams(location.search);
  if (p.get('project')) document.getElementById('project').value = p.get('project');
  if (p.get('title')) document.getElementById('title').value = p.get('title');
  if (p.get('url')) document.getElementById('url').value = p.get('url');
  if (p.get('text')) document.getElementById('summary').value = p.get('text');

  var selectedFile = null;
  var imgInput = document.getElementById('imgFile');
  var dropZone = document.getElementById('dropZone');
  var previewWrap = document.getElementById('previewWrap');
  var previewImg = document.getElementById('previewImg');
  var previewName = document.getElementById('previewName');
  var previewSize = document.getElementById('previewSize');
  var clearImgBtn = document.getElementById('clearImg');
  var resultBox = document.getElementById('result');

  function setFile(file) {
    if (!file) {
      selectedFile = null;
      imgInput.value = '';
      previewWrap.classList.remove('show');
      previewImg.removeAttribute('src');
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      showResult('err', '图片超过 5MB 上限，请压缩后再试');
      return;
    }
    selectedFile = file;
    previewName.textContent = file.name || '剪贴板截图.png';
    previewSize.textContent = (file.size / 1024).toFixed(1) + ' KB · ' + (file.type || 'image');
    var reader = new FileReader();
    reader.onload = function(ev) {
      previewImg.src = ev.target.result;
      previewWrap.classList.add('show');
    };
    reader.readAsDataURL(file);
  }

  dropZone.addEventListener('click', function(e){
    if (e.target === clearImgBtn) return;
    imgInput.click();
  });
  imgInput.addEventListener('change', function(){
    if (imgInput.files && imgInput.files[0]) setFile(imgInput.files[0]);
  });
  clearImgBtn.addEventListener('click', function(e){
    e.stopPropagation();
    setFile(null);
  });
  document.addEventListener('paste', function(e){
    var items = (e.clipboardData && e.clipboardData.items) || [];
    for (var i = 0; i < items.length; i++) {
      if (items[i].type && items[i].type.indexOf('image/') === 0) {
        var f = items[i].getAsFile();
        if (f) { setFile(f); break; }
      }
    }
  });

  function csrf(){ var m = document.cookie.match(/(?:^|; )csrf_token=([^;]*)/); return m ? decodeURIComponent(m[1]) : ''; }
  function showResult(kind, htmlStr) {
    resultBox.className = 'result ' + kind;
    resultBox.innerHTML = htmlStr;
  }
  function esc(s) {
    return String(s || '').replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; });
  }

  document.getElementById('f').addEventListener('submit', function(e){
    e.preventDefault();
    var urlVal = document.getElementById('url').value.trim();
    var titleVal = document.getElementById('title').value.trim();
    var projVal = document.getElementById('project').value.trim();
    var sumVal = document.getElementById('summary').value.trim();
    if (!urlVal && !titleVal && !sumVal && !selectedFile) {
      showResult('err', '请至少填入文章链接、选择一张截图，或填写一段随手笔记');
      return;
    }
    var btn = document.getElementById('btn');
    btn.disabled = true;
    btn.textContent = urlVal && document.getElementById('fetchUrl').checked ? '抓取正文并入库中...' : '提交中...';
    resultBox.className = 'result';

    var hdr = {};
    var tok = csrf();
    if (tok) hdr['X-CSRF-Token'] = tok;

    var fetchOpts;
    if (selectedFile) {
      var fd = new FormData();
      fd.append('project', projVal);
      fd.append('title', titleVal);
      fd.append('url', urlVal);
      fd.append('summary', sumVal);
      fd.append('fetch_url', document.getElementById('fetchUrl').checked ? '1' : '0');
      fd.append('auto_distill', document.getElementById('autoDistill').checked ? '1' : '0');
      fd.append('image', selectedFile, selectedFile.name || 'screenshot.png');
      fetchOpts = { method: 'POST', credentials: 'include', headers: hdr, body: fd };
    } else {
      hdr['Content-Type'] = 'application/json';
      fetchOpts = {
        method: 'POST', credentials: 'include', headers: hdr,
        body: JSON.stringify({
          project: projVal, title: titleVal, url: urlVal, summary: sumVal,
          fetch_url: document.getElementById('fetchUrl').checked,
          auto_distill: document.getElementById('autoDistill').checked
        })
      };
    }

    fetch('/api/vault/inbox/quick', fetchOpts)
      .then(function(r){ return r.json().then(function(d){ return {ok:r.ok, d:d}; }); })
      .then(function(res){
        if (!res.ok || !res.d || res.d.code !== 200) throw new Error((res.d && res.d.message) || '提交失败');
        var data = res.d.data || {};
        var lines = ['<strong>✓ ' + esc(res.d.message || '已存入 Home-Vault') + '</strong>'];
        if (data.fetched_title) lines.push('已抓标题：' + esc(data.fetched_title) + '（' + (data.fetched_chars || 0) + ' 字）');
        if (data.fetch_error) lines.push('正文抓取跳过：' + esc(data.fetch_error) + '（已保留原始链接）');
        if (data.has_image) lines.push('已附截图：' + esc(data.image_mime || 'image') + '（' + ((data.image_bytes || 0)/1024).toFixed(1) + ' KB）');
        lines.push('<a href="/vault.html#inbox">前往知识库查看待审卡片 →</a>');
        showResult('ok', lines.join('<br>'));
        document.getElementById('title').value = '';
        document.getElementById('url').value = '';
        document.getElementById('summary').value = '';
        setFile(null);
      })
      .catch(function(err){ showResult('err', esc(err.message || '提交失败')); })
      .finally(function(){ btn.disabled = false; btn.textContent = '存入 Home-Vault'; });
  });
})();
</script>
</body>
</html>`
