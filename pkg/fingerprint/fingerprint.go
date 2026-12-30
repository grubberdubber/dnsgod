// Package fingerprint maps CNAME targets and verification records to hosting
// providers for takeover and cloud intelligence analysis.
package fingerprint

import "strings"

// Provider describes a hosting/SaaS provider fingerprint.
type Provider struct {
	Name         string   `json:"name"`
	Suffixes     []string `json:"suffixes"`
	TakeoverRisk string   `json:"takeover_risk"`
}

// Providers is the built-in provider fingerprint catalog.
var Providers = []Provider{
	{Name: "GitHub Pages", Suffixes: []string{"github.io"}, TakeoverRisk: "high"},
	{Name: "GitHub", Suffixes: []string{"github.com"}, TakeoverRisk: "medium"},
	{Name: "Heroku", Suffixes: []string{"herokuapp.com", "herokudns.com", "herokussl.com"}, TakeoverRisk: "high"},
	{Name: "AWS S3", Suffixes: []string{"s3.amazonaws.com", "s3-website-us-east-1.amazonaws.com", "s3-website-us-west-1.amazonaws.com", "s3-website-us-west-2.amazonaws.com", "s3-website-eu-west-1.amazonaws.com", "s3-website-ap-southeast-1.amazonaws.com", "s3-website-ap-southeast-2.amazonaws.com", "s3-website-ap-northeast-1.amazonaws.com", "s3-website-sa-east-1.amazonaws.com", "s3-website.eu-central-1.amazonaws.com", "s3-website.eu-west-2.amazonaws.com"}, TakeoverRisk: "high"},
	{Name: "AWS Elastic Beanstalk", Suffixes: []string{"elasticbeanstalk.com"}, TakeoverRisk: "high"},
	{Name: "AWS CloudFront", Suffixes: []string{"cloudfront.net"}, TakeoverRisk: "high"},
	{Name: "AWS Load Balancer", Suffixes: []string{"elb.amazonaws.com"}, TakeoverRisk: "medium"},
	{Name: "AWS API Gateway", Suffixes: []string{"execute-api.amazonaws.com"}, TakeoverRisk: "medium"},
	{Name: "Azure App Service", Suffixes: []string{"azurewebsites.net"}, TakeoverRisk: "high"},
	{Name: "Azure Cloud Service", Suffixes: []string{"cloudapp.azure.com", "cloudapp.net"}, TakeoverRisk: "high"},
	{Name: "Azure Traffic Manager", Suffixes: []string{"trafficmanager.net"}, TakeoverRisk: "high"},
	{Name: "Azure Edge", Suffixes: []string{"azureedge.net"}, TakeoverRisk: "high"},
	{Name: "Azure Blob Storage", Suffixes: []string{"blob.core.windows.net"}, TakeoverRisk: "high"},
	{Name: "Google Cloud Storage", Suffixes: []string{"storage.googleapis.com", "storage.cloud.google.com"}, TakeoverRisk: "high"},
	{Name: "Google App Engine", Suffixes: []string{"appspot.com"}, TakeoverRisk: "high"},
	{Name: "Google Cloud Run", Suffixes: []string{"run.app"}, TakeoverRisk: "medium"},
	{Name: "Firebase", Suffixes: []string{"web.app", "firebaseapp.com"}, TakeoverRisk: "high"},
	{Name: "Shopify", Suffixes: []string{"myshopify.com"}, TakeoverRisk: "high"},
	{Name: "Fastly", Suffixes: []string{"fastly.net", "global.ssl.fastly.net"}, TakeoverRisk: "medium"},
	{Name: "Netlify", Suffixes: []string{"netlify.app", "netlify.com"}, TakeoverRisk: "high"},
	{Name: "Vercel", Suffixes: []string{"vercel.app", "now.sh", "vercel-dns.com"}, TakeoverRisk: "high"},
	{Name: "WordPress", Suffixes: []string{"wordpress.com"}, TakeoverRisk: "high"},
	{Name: "Tumblr", Suffixes: []string{"tumblr.com"}, TakeoverRisk: "high"},
	{Name: "Zendesk", Suffixes: []string{"zendesk.com"}, TakeoverRisk: "high"},
	{Name: "Cargo", Suffixes: []string{"cargocollective.com"}, TakeoverRisk: "high"},
	{Name: "Surge", Suffixes: []string{"surge.sh"}, TakeoverRisk: "high"},
	{Name: "Ghost", Suffixes: []string{"ghost.io"}, TakeoverRisk: "high"},
	{Name: "Pantheon", Suffixes: []string{"pantheonsite.io"}, TakeoverRisk: "high"},
	{Name: "Read the Docs", Suffixes: []string{"readthedocs.io"}, TakeoverRisk: "high"},
	{Name: "Bitbucket", Suffixes: []string{"bitbucket.io"}, TakeoverRisk: "high"},
	{Name: "Fly.io", Suffixes: []string{"fly.dev"}, TakeoverRisk: "high"},
	{Name: "Render", Suffixes: []string{"onrender.com"}, TakeoverRisk: "high"},
	{Name: "Unbounce", Suffixes: []string{"unbouncepages.com"}, TakeoverRisk: "high"},
	{Name: "Statuspage", Suffixes: []string{"statuspage.io"}, TakeoverRisk: "high"},
	{Name: "UserVoice", Suffixes: []string{"uservoice.com"}, TakeoverRisk: "high"},
	{Name: "Discourse", Suffixes: []string{"discourse.org"}, TakeoverRisk: "medium"},
	{Name: "Launchrock", Suffixes: []string{"launchrock.com"}, TakeoverRisk: "high"},
	{Name: "Kajabi", Suffixes: []string{"kajabi.com"}, TakeoverRisk: "high"},
	{Name: "Tilda", Suffixes: []string{"tilda.ws"}, TakeoverRisk: "high"},
	{Name: "Helpjuice", Suffixes: []string{"helpjuice.com"}, TakeoverRisk: "high"},
	{Name: "Canny", Suffixes: []string{"canny.io"}, TakeoverRisk: "high"},
	{Name: "UptimeRobot", Suffixes: []string{"uptimerobot.com"}, TakeoverRisk: "medium"},
	{Name: "Pingdom", Suffixes: []string{"pingdom.com"}, TakeoverRisk: "medium"},
	{Name: "SimpleBooklet", Suffixes: []string{"simplebooklet.com"}, TakeoverRisk: "high"},
	{Name: "Ngrok", Suffixes: []string{"ngrok.io", "ngrok.app"}, TakeoverRisk: "high"},
	{Name: "Cloudflare", Suffixes: []string{"cdn.cloudflare.net"}, TakeoverRisk: "low"},
	{Name: "Akamai", Suffixes: []string{"akamaiedge.net", "akamaihd.net"}, TakeoverRisk: "low"},
	{Name: "DigitalOcean", Suffixes: []string{"digitaloceanspaces.com"}, TakeoverRisk: "high"},
	{Name: "Linode", Suffixes: []string{"linodeobjects.com"}, TakeoverRisk: "high"},
	{Name: "Oracle Cloud", Suffixes: []string{"objectstorage.oraclecloud.com"}, TakeoverRisk: "high"},
	{Name: "IBM Cloud", Suffixes: []string{"bluemix.net"}, TakeoverRisk: "high"},
	{Name: "Alibaba Cloud", Suffixes: []string{"aliyuncs.com"}, TakeoverRisk: "medium"},
	{Name: "Mailgun", Suffixes: []string{"mailgun.org"}, TakeoverRisk: "medium"},
	{Name: "SendGrid", Suffixes: []string{"sendgrid.net"}, TakeoverRisk: "medium"},
	{Name: "WP Engine", Suffixes: []string{"wpengine.com"}, TakeoverRisk: "medium"},
	{Name: "Kinsta", Suffixes: []string{"kinsta.cloud"}, TakeoverRisk: "medium"},
	{Name: "Squarespace", Suffixes: []string{"squarespace.com"}, TakeoverRisk: "high"},
	{Name: "Weebly", Suffixes: []string{"weebly.com"}, TakeoverRisk: "high"},
	{Name: "Wix", Suffixes: []string{"wixsite.com"}, TakeoverRisk: "high"},
	{Name: "BigCommerce", Suffixes: []string{"bigcommerce.com"}, TakeoverRisk: "high"},
	{Name: "Acquia", Suffixes: []string{"acquia-sites.com"}, TakeoverRisk: "high"},
	{Name: "Contentful", Suffixes: []string{"contentful.com"}, TakeoverRisk: "medium"},
	{Name: "Prismic", Suffixes: []string{"prismic.io"}, TakeoverRisk: "high"},
}

// MatchCNAME returns the provider whose suffix matches target (if any).
func MatchCNAME(target string) (Provider, bool) {
	t := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	if t == "" {
		return Provider{}, false
	}
	best := Provider{}
	bestLen := 0
	for _, p := range Providers {
		for _, s := range p.Suffixes {
			s = strings.ToLower(s)
			if t == s || strings.HasSuffix(t, "."+s) {
				if len(s) > bestLen {
					best = p
					bestLen = len(s)
				}
			}
		}
	}
	if bestLen == 0 {
		return Provider{}, false
	}
	return best, true
}

// VerificationPatterns maps TXT verification prefixes to providers.
var VerificationPatterns = []struct {
	Prefix   string
	Provider string
}{
	{"google-site-verification=", "Google"},
	{"MS=", "Microsoft 365"},
	{"v=spf1 include:_spf.google.com", "Google Workspace"},
	{"v=spf1 include:spf.protection.outlook.com", "Microsoft 365"},
	{"v=spf1 include:mailgun.org", "Mailgun"},
	{"v=spf1 include:sendgrid.net", "SendGrid"},
	{"v=spf1 include:amazonses.com", "Amazon SES"},
	{"amazonses:", "Amazon SES"},
	{"apple-domain-verification=", "Apple"},
	{"facebook-domain-verification=", "Meta"},
	{"docusign=", "DocuSign"},
	{"atlassian-domain-verification=", "Atlassian"},
	{"zoom-verification=", "Zoom"},
	{"stripe-verification=", "Stripe"},
	{"shopify-verification=", "Shopify"},
	{"slack-domain-verification=", "Slack"},
	{"dropbox-site-verification=", "Dropbox"},
	{"cloudflare-verify=", "Cloudflare"},
}

// MatchVerification returns the provider for a TXT verification record.
func MatchVerification(txt string) (string, bool) {
	t := strings.TrimSpace(txt)
	lower := strings.ToLower(t)
	for _, v := range VerificationPatterns {
		if strings.HasPrefix(lower, strings.ToLower(v.Prefix)) {
			return v.Provider, true
		}
	}
	return "", false
}
