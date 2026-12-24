package proxypolicy

import "testing"

func TestLikelyAIServiceHost(t *testing.T) {
	for _, host := range []string{
		"api.openai.com",
		"ab.chatgpt.com:443",
		"api.deepseek.com",
		"www.doubao.com",
		"chat2.qianwen.com",
		"generativelanguage.googleapis.com",
		"example.openai.azure.com",
		"bedrock-runtime.us-east-1.amazonaws.com",
		"dashscope.aliyuncs.com",
	} {
		if !LikelyAIServiceHost(host) {
			t.Fatalf("AI host %q was not recognized", host)
		}
	}
	for _, host := range []string{
		"accounts.google.com",
		"android.clients.google.com",
		"index.docker.io",
		"drive.weixin.qq.com",
		"gateway.icloud.com.cn",
		"203.0.113.46:443",
		"example.aliyuncs.com",
	} {
		if LikelyAIServiceHost(host) {
			t.Fatalf("non-AI host %q was classified as AI", host)
		}
	}
}
