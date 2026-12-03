# IaC 보안 점검 — Terraform (tfsec · checkov)

화이트햇 스쿨 4기 DevSecOps(Infrastructure) 과제. 급하게 만든 사내 웹서비스 인프라 코드를 tfsec(v1.28.14)로 스캔해 위험 설정을 찾고, 고친 뒤 다시 스캔했다.

## 결과

| 심각도 | 수정 전 | 1차 수정 | 최종 |
| --- | --- | --- | --- |
| CRITICAL | 4 | 0 | 0 |
| HIGH | 10 | 0 | 0 |
| MEDIUM | 5 | 4 | 0 |
| LOW | 5 | 1 | 0 |
| 합계 | 24 | 5 | 0 |

과제 목표는 CRITICAL·HIGH 0이었다. 남은 MEDIUM·LOW 5건(백업 보관기간, IAM 인증, 삭제 보호, S3 접근 로그, 성능 인사이트)도 원인을 확인하고 같이 조치했다.

## 수정 전에 걸린 항목 (CRITICAL·HIGH)

| 심각도 | tfsec 룰 | 내용 |
| --- | --- | --- |
| CRITICAL | aws-ec2-no-public-ingress-sgr | SSH(22)를 `0.0.0.0/0`에 개방 |
| CRITICAL | aws-ec2-no-public-ingress-sgr | MySQL(3306)을 `0.0.0.0/0`에 개방 |
| CRITICAL | aws-ec2-no-public-egress-sgr | 아웃바운드 전체 개방 |
| CRITICAL | aws-rds-no-public-db-access | RDS `publicly_accessible = true` |
| HIGH | aws-s3-enable-bucket-encryption 외 5개 | S3 미암호화, 퍼블릭 ACL·정책 차단 없음 |
| HIGH | aws-rds-encrypt-instance-storage-data | RDS 저장 데이터 미암호화 |
| HIGH | aws-ec2-enable-volume-encryption | EBS 볼륨 미암호화 |

## 어떻게 고쳤나

수정한 코드: [`fixed/main.tf`](./fixed/main.tf). 기준은 세 가지다. 필요한 대역만 연다, 저장 데이터는 기본으로 암호화한다, 비밀정보는 코드에서 뺀다.

| 항목 | 수정 전 | 수정 후 | 이유 |
| --- | --- | --- | --- |
| SSH 포트 | `22 ← 0.0.0.0/0` | `22 ← var.admin_cidr` | 전 세계에 열려 있으면 무차별 로그인 시도의 표적이 된다 |
| MySQL 포트 | `3306 ← 0.0.0.0/0` | `3306 ← var.vpc_cidr` | DB 포트를 인터넷에 직접 노출하면 약한 비밀번호 하나로 바로 뚫린다 |
| 아웃바운드 | `0.0.0.0/0` | 내부 VPC 대역 | 침해 후 데이터 반출 경로를 줄인다 |
| RDS 공개 | `publicly_accessible = true` | `false` | 인터넷에서 DB 엔드포인트에 직접 접근 가능했다 |
| DB 비밀번호 | 코드에 하드코딩 | `var.db_password` (sensitive) | 코드나 Git 이력이 새면 비밀번호도 같이 샌다 |
| S3 | `public-read`, 암호화 없음 | `private`, SSE-KMS, 퍼블릭 차단 4종 | 로그에 IP·요청 경로·토큰이 남을 수 있다 |
| RDS·EBS 암호화 | 없음 | KMS 고객관리키(CMK)로 암호화 | 스냅샷·백업이 유출돼도 평문으로 읽히지 않게 |

가장 위험하다고 본 건 MySQL을 `0.0.0.0/0`으로 연 것이다. 하드코딩된 약한 비밀번호와 겹치면 포트 개방과 약한 인증이 만나 바로 침해로 이어질 수 있다.

## 스캔 방법

```bash
./scan.sh tfsec   homework/vulnerable   # 수정 전
./scan.sh checkov homework/vulnerable
./scan.sh tfsec   homework/fixed        # 수정 후
./scan.sh checkov homework/fixed
```

`scan.sh`는 과제에서 제공된 스크립트로, Docker로 tfsec·checkov를 실행한다.

## 추가로 해본 것

- **공개 저장소 점검:** 학습용으로 일부러 취약하게 만든 [bridgecrewio/terragoat](https://github.com/bridgecrewio/terragoat)를 스캔했다. 고객 데이터 파일이 들어가는 S3 버킷만 암호화가 빠져 있는 것을 찾았다(tfsec `aws-s3-enable-bucket-encryption`, checkov `CKV_AWS_145`).
- **IMDSv1:** 취약한 EC2 설정을 직접 만들어 스캔했다. `http_tokens = "optional"`이면 SSRF 하나로 인스턴스 역할의 임시 자격증명이 털릴 수 있다. `required`로 바꿔 IMDSv2를 강제했다.
- **스캐너는 맥락을 모른다:** 웹서버라 443을 `0.0.0.0/0`으로 열었는데 tfsec은 이걸 CRITICAL로 잡았다. 포트를 여는 걸 정당화하는 대신 인스턴스를 로드밸런서(ALB) 뒤에 두는 구조로 바꾸자 CRITICAL·HIGH가 0이 됐다.
- **커스텀 정책:** Conftest(OPA Rego)로 S3 `public-read`, SSH·MySQL `0.0.0.0/0` 개방, RDS 공개 접근을 막는 규칙 4개를 작성했다. 취약 코드에서는 4건 모두 걸렸고(`4 tests, 0 passed, 4 failures`), 고친 코드는 모두 통과했다.

```rego
deny contains msg if {
	rule := input.resource.aws_security_group[name][_].ingress[_]
	rule.from_port == 3306
	rule.cidr_blocks[_] == "0.0.0.0/0"
	msg := sprintf("[SG] '%s' 이 MySQL(3306)을 0.0.0.0/0 에 개방했습니다", [name])
}
```
