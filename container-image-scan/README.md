# 컨테이너 이미지 취약점 점검 — Amazon ECR · Inspector

화이트햇 스쿨 4기 컨테이너 보안 및 운영 과제. 지원이 끝난 베이스 이미지와 최신 베이스 이미지를 각각 ECR에 올리고, Inspector 자동 스캔 결과를 비교했다. 애플리케이션 코드는 건드리지 않고 베이스 이미지만 바꿨다.

## 결과 (linux/amd64 단일 이미지 기준)

| 구분 | 이미지 | Critical | High | Medium | Low | 전체 |
| --- | --- | --- | --- | --- | --- | --- |
| Before | `python:3.6-slim` | 25 | 88 | 75 | 8 | 199 |
| After | `python:3.12-slim` | 1 | 1 | 1 | 0 | 3 |
| 감소 | | −24 (96.0%) | −87 (98.9%) | −74 | −8 | −196 (98.5%) |

Before에서 잡힌 건 대부분 openssl, gnutls28, glibc, perl 같은 OS 패키지 취약점이다. 상당수가 이미 패치가 나와 있었는데(`수정 가능: YES`), `python:3.6`이 2021년 12월에 지원이 끝나 이미지에 반영되지 않은 채 쌓여 있었다.

After에 남은 3건은 성격이 다르다.

| CVE | 패키지 | 심각도 | 조치 |
| --- | --- | --- | --- |
| CVE-2026-5450 | glibc | CRITICAL | 업스트림 패치 미출시 |
| CVE-2026-48961 | perl | HIGH | 업스트림 패치 미출시 |
| CVE-2026-3219 | pip | MEDIUM | pip 업그레이드로 해소 가능 |

최신 베이스 이미지를 쓰면 조치할 수 있는 취약점은 사실상 다 빠지고, 지금 당장 고칠 수 없는 신규 취약점만 남는다.

## 실습 절차

환경은 AWS CloudShell + crane. CloudShell 홈 디렉터리가 1GB라서 Docker로 이미지를 내려받는 대신, 레지스트리 간에 바로 복사하는 crane을 썼다.

```bash
export REGION=ap-northeast-2
export ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
export ECR=$ACCOUNT_ID.dkr.ecr.$REGION.amazonaws.com

aws ecr create-repository --repository-name workshop/vuln-app --region $REGION
aws inspector2 enable --resource-types ECR --region $REGION

# ECR 로그인 (crane)
aws ecr get-login-password --region $REGION \
  | crane auth login --username AWS --password-stdin $ECR

# Before / After 이미지 복사
crane copy public.ecr.aws/docker/library/python:3.6-slim  $ECR/workshop/vuln-app:py36
crane copy public.ecr.aws/docker/library/python:3.12-slim $ECR/workshop/vuln-app:py312

# 멀티아키텍처 index에서 linux/amd64 이미지만 골라 태그 부여
REPO=$ECR/workshop/vuln-app
for SRC in py36 py312; do
  D=$(crane manifest $REPO:$SRC | jq -r '.manifests[]
      | select(.platform.os == "linux")
      | select(.platform.architecture == "amd64") | .digest')
  crane tag $REPO@$D ${SRC}-amd64
done

# 심각도별 집계
for T in py36-amd64 py312-amd64; do
  TAG='{"comparison":"EQUALS","value":"'$T'"}'
  ST='{"comparison":"EQUALS","value":"ACTIVE"}'
  aws inspector2 list-findings --region $REGION \
    --filter-criteria '{"ecrImageTags":['$TAG'],"findingStatus":['$ST']}' \
    --query 'findings[].severity' --output text | tr '\t' '\n' | sort | uniq -c
done
```

## 트러블슈팅

- **멀티아키텍처 Image Index는 스캔되지 않는다.** `crane copy`로 복사한 이미지는 8개 플랫폼을 묶은 index였고, index 자체에는 OS·패키지 정보가 없어 `UnsupportedImageError`가 났다. 하위 linux/amd64 이미지의 다이제스트에 태그를 따로 붙여 해결했다. 재업로드가 필요 없다.
- **저장소 단위 집계는 8개 플랫폼의 합계다.** 저장소 전체로 세면 Critical 175·High 620이 나왔다. amd64만 걸러야 콘솔의 단일 이미지 수치(Critical 25·High 88)와 맞았다.
- **무료 플랜에서는 Inspector를 켤 수 없다.** `SubscriptionRequiredException`이 났고, 유료 플랜으로 전환한 뒤 15일 무료 평가판으로 진행했다.

## 정리

과제가 끝난 뒤 ECR 리포지토리를 삭제하고 Inspector ECR 스캔을 껏다. 예기치 않은 과금에 대비해 AWS Budgets에 Zero-Spend 예산 알림도 걸어듀다.

## 실무에 옮기면

| 영역 | 적용 |
| --- | --- |
| 베이스 이미지 | 지원 기간 안의 최신 버전, slim·distroless 사용, digest로 버전 고정 |
| 빌드 | multi-stage 빌드로 빌드 도구를 런타임 이미지에서 제외 |
| 실행 | non-root 사용자로 실행 |
| 운영 | 주기적 재빌드, CI에서 push 전에 스캔 |
| 레지스트리 | Inspector 상시 스캔, 심각도 기준 배포 차단 |
