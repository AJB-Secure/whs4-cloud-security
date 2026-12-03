# whs4-cloud-security

화이트햇 스쿨 4기 클라우드 보안 과제 정리. 스캐너로 위험 설정과 취약점을 찾고, 고친 뒤 다시 스캔해서 줄어든 것을 확인하는 흐름으로 진행했다.

| 폴더 | 내용 | 결과 |
| --- | --- | --- |
| [`iac-terraform`](./iac-terraform) | 취약한 Terraform 코드를 tfsec·checkov로 점검하고 수정 | 위험 항목 24건 → 0건 (CRITICAL 4·HIGH 10 → 0) |
| [`container-image-scan`](./container-image-scan) | Amazon ECR·Inspector로 오래된 베이스 이미지와 최신 이미지 비교 | 취약점 199건 → 3건 (98.5% 감소) |
