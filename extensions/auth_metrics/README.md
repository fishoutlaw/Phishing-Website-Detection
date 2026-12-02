# 확장안 1: 인증 지표 평가와 차단 기준 대시보드

원본 모델을 사용자 인증 시스템의 평가 지표(FAR, FRR, EER)로 다시 평가하고, 피싱 차단 기준(임계값)을 슬라이더로 바꿔 보는 대시보드를 만듭니다.
결과와 해석은 [확장안 1 보고서](../../reports/extension_report.md)에 있습니다.

| 인증 용어 | 이 프로젝트에서 |
|---|---|
| 정당한 사용자 | 정상 사이트 (허용해야 함) |
| 공격자 | 피싱 사이트 (차단해야 함) |
| FA, FAR (보안) | 피싱 사이트를 허용한 경우, 그 비율 |
| FR, FRR (사용성) | 정상 사이트를 차단한 경우, 그 비율 |
| EER | 기준을 바꿔 가며 FAR = FRR이 되는 점의 오류율 (ROC 곡선에서 선형 보간) |

## 실행

저장소 루트에서 실행합니다. Python 3.13, scikit-learn 1.9, xgboost 3.4에서 확인했습니다.

```bash
pip install -r extensions/auth_metrics/requirements.txt
python extensions/auth_metrics/reproduce.py      # 1단계: 재현 (시드 5개, 약 1분 20초)
python extensions/auth_metrics/ext2_scores.py    # (선택) 확장안 2 탐지기 점수, 공격 전/후 (약 10초)
python extensions/auth_metrics/auth_metrics.py   # 2단계: 인증 지표 + 대시보드 (약 15초)
```

`ext2_scores.py`는 확장안 2(`extensions/adversarial/`) 코드를 고치지 않고 불러 쓰므로 `pip install -r extensions/adversarial/requirements.txt`도 필요해요. 건너뛰면 대시보드에 확장안 1 모델만 나와요.

`extensions/auth_metrics/results/dashboard.html`을 브라우저로 열면 됩니다. 서버나 인터넷 연결이 없어도 동작합니다.

## 파일

| 파일 | 내용 |
|---|---|
| `common.py` | 데이터 분할과 모델 학습. 메인 노트북과 같은 순서·설정이라 시드 0이면 노트북과 같은 결과 |
| `reproduce.py` | 모델 5개를 시드 5개로 학습해 정확도·Precision·Recall·F1·AUC 평균±표준편차, ROC 곡선 저장 |
| `auth_metrics.py` | TA/TR/FA/FR, FAR, FRR, EER, F1(두 기준), 빠른 설정 임계값 계산, FAR·FRR 곡선, 대시보드 생성 |
| `ext2_scores.py` | 확장안 2 탐지기 3개를 첫 번째 호스트 분할에서 학습하고, 테스트 URL 점수를 공격 전/후로 저장 |
| `dashboard_template.html` | 대시보드 틀. `auth_metrics.py`가 테스트 점수를 넣어 `results/dashboard.html`을 만듦 |

| 결과 (`results/`) | 내용 |
|---|---|
| `reproduction_by_seed.csv`, `reproduction_summary.csv` | 시드별 결과, 모델별 평균±표준편차와 원본 노트북 정확도 비교 |
| `roc_curves.png` | 모델 5개 ROC 곡선 (시드 0) |
| `metrics.csv` | 모델별 인증 지표, 빠른 설정 임계값, 공격 후 FAR·EER |
| `scores_test.csv` | 테스트 URL 2,000개의 모델별 피싱 점수 (공격 전, 피싱은 공격 후도) |
| `far_frr_curves.png` | 기준에 따른 FAR·FRR 곡선과 EER 점, 공격 후 FAR (점선) |
| `dashboard.html` | 차단 기준 조절 대시보드 |
| `ext2_scores.csv`, `ext2_info.json` | 확장안 2 탐지기의 URL별 점수 (공격 전/후)와 분할 정보 |
| `ext2_metrics.csv` | 확장안 2 탐지기의 인증 지표, 공격 후 FAR·EER |
| `ext2_far_frr_curves.png` | 확장안 2 탐지기의 공격 전/후 FAR·FRR 곡선 |

## 참고

- 오토인코더는 노트북이 분류가 아니라 복원 정확도를 내기 때문에 뺐습니다.
- SVM은 확률을 내지 않아서 결정 함수 값에 로지스틱 함수를 씌워 0~1 점수로 바꿨습니다. 순서가 그대로라 FAR·FRR·EER은 달라지지 않고, 0.5가 원래 SVM의 판정 기준과 같습니다.
- "XGBoost (URL only)"는 URL 문자열에서 바로 계산되는 특징 8개만 쓰는 경량 모델입니다.
- "공격 후" 점수: 확장안 1 모델은 `auth_metrics.py`가 확장안 2의 위협 모델(`extensions/adversarial/threat_model.py`)로 URL·HTML 특징 값을 최대 3개 바꾸고, 확장안 2 탐지기는 `ext2_scores.py`가 확장안 2의 URL 수정 공격을 최대 3번 적용합니다. 확장안 2 폴더가 없으면 공격 없이 진행합니다.
- 확장안 2의 공격은 점수가 0.5 아래로 내려가면 멈춰서, 그대로 쓰면 기준을 조금만 낮춰도 공격이 막히는 것처럼 보입니다. 여기서는 같은 공격을 3번을 다 쓸 때까지 계속해서 점수를 최대한 낮춥니다. 기준 0.5에서는 두 방식의 결과가 같습니다.
- F1은 피싱을 양성으로 본 값(`f1_phish`)과 인증 관점처럼 정상(허용)을 양성으로 본 값(`f1_legit`)을 모두 `metrics.csv`에 저장합니다.
