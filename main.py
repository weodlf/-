import urllib.parse
import math

def calculate_entropy(text):
    """글자의 무작위성(엔트로피)을 계산하는 기초 AI 알고리즘.
    해킹 사이트들은 보통 의미 없는 무작위 글자(예: abcd123xyz.com)를 많이 씁니다."""
    if not text:
        return 0
    entropy = 0
    for x in set(text):
        p_x = text.count(x) / len(text)
        entropy += - p_x * math.log2(p_x)
    return entropy

def ai_analyze_url(user_url):
    print(f"\n[*] '{user_url}' AI 패턴 분석을 시작합니다...")
    
    if not user_url.startswith(('http://', 'https://')):
        user_url = 'http://' + user_url
        
    try:
        parsed_url = urllib.parse.urlparse(user_url)
        domain = parsed_url.netloc.lower()
        if domain.startswith("www."):
            domain = domain[4:]
            
        # ⚠️ 위험 점수 산정 (기본 0점 시작)
        risk_score = 0
        reasons = []
        
        # 규칙 1: 도메인 길이 분석 (해킹 사이트는 사칭을 위해 주소가 비정상적으로 긴 경우가 많음)
        if len(domain) > 25:
            risk_score += 30
            reasons.append("도메인 주소의 길이가 비정상적으로 김 (+30점)")
            
        # 규칙 2: 대시(-) 개수 분석 (예: naver-login-security-update.com 등 사칭 수법)
        dash_count = domain.count('-')
        if dash_count >= 2:
            risk_score += 35
            reasons.append(f"사칭 사이트 유도용 대시(-) 기호가 {dash_count}개 이상 포함됨 (+35점)")
            
        # 규칙 3: AI 엔트로피(무작위성) 분석 (의미 없는 자동 생성 도메인 탐지)
        entropy = calculate_entropy(domain)
        if entropy > 3.5:
            risk_score += 25
            reasons.append("알파벳 배열이 사람이 만든 단어가 아닌 자동 생성된 패턴 같음 (+25점)")
            
        # 규칙 4: 숫자가 너무 많이 포함되었는지 분석
        digit_count = sum(c.isdigit() for c in domain)
        if digit_count > 4:
            risk_score += 20
            reasons.append(f"주소에 보안을 흐리는 숫자가 {digit_count}개 이상 포함됨 (+20점)")

        # 🚨 최종 결과 판정
        print("\n================ AI 분석 결과 ================")
        print(f"📊 위험 지수: {risk_score} / 100 점")
        
        if risk_score >= 60:
            print("🚨 판정: [위험] 해킹 및 피싱 사이트일 확률이 매우 높습니다!")
        elif risk_score >= 30:
            print("⚠️ 판정: [의심] 일반적인 주소 형태가 아닙니다. 주의하세요.")
        else:
            print("💚 판정: [안전] 정상적인 도메인 패턴입니다.")
            
        if reasons:
            print("\n🔎 탐지된 위험 요소:")
            for reason in reasons:
                print(f" - {reason}")
        print("=============================================")

    except Exception as e:
        print(f"[-] 분석 오류 발생: {e}")

if __name__ == "__main__":
    print("=== AI 기반 도메인 패턴 위험성 탐지기 ===")
    target = input("검사할 URL을 입력하세요: ").strip()
    if target:
        ai_analyze_url(target)
