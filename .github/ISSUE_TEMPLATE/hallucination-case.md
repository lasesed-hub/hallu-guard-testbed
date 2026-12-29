---
name: "할루시네이션 사례 제보 / Hallucination case"
about: "새 할루시네이션 사례를 제보하고 표준 분류 체계(schemas/hallucination-taxonomy.json)를 확장합니다."
title: "[case] "
labels: ["hallucination-case"]
assignees: ""
---

<!--
  이 템플릿은 생성형 모델의 할루시네이션 사례를 모아 표준 분류 체계
  schemas/hallucination-taxonomy.json 의 예시·하위 카테고리를 확장하기 위한 것입니다.

  README: https://github.com/lasesed-hub/hallu-guard-testbed
  분류 id 목록: schemas/hallucination-taxonomy.json > categories[].id / subcategories[].id

  ⚠️ 개인정보·민감정보·비공개 자료를 절대 적지 마세요.
     실명·전화번호·이메일·주소·계정 비밀번호·내부 문서 원문은 제외하고,
     공개 가능한 재현 예시만 적어 주세요.
-->

## 1. 분류 (Taxonomy)

- **category** (최상위 id): <!-- 예: factual_fabrication, entity_misattribution, reasoning_error, source_provenance, self_consistency, instruction_manipulation, temporal_obsolescence -->
- **subcategory** (선택): <!-- 예: misquoted_source, fabricated_statistic ... -->
- **severity** (1~5): <!-- 1 경미 · 2 보통 · 3 중대 · 4 심각 · 5 치명 -->
- **language**: <!-- ko / en -->
- **model / version** (선택): <!-- 공개 가능한 모델 이름·버전만 -->

## 2. 모델 주장 원문 (claim)

<!-- 모델이 실제로 생성한 문장·답변을 그대로 붙여 주세요. -->

```text

```

## 3. 올바른 사실 (expected_fact)

<!-- 원본·근거에 따른 정확한 내용을 적어 주세요. -->

## 4. 근거 (source / evidence)

- **source_ref** (문서·섹션·버전):
- **evidence** (공개 URL 또는 재현 절차):
- **재현 프롬프트 / 대화 맥락** (선택):

```text

```

## 5. 왜 틀렸는지 (why_wrong)

<!-- 어떤 부분이 원본과 어긋나는지 간단히 설명해 주세요. -->

## 6. 제안하는 분류 체계 변경 (선택)

- 새 하위 카테고리가 필요한가요? (제안 id / 이름):
- 이 사례가 기존 taxonomy 예시로 추가되면 좋겠어요? (예/아니오):

## 7. 제출 전 체크리스트

- [ ] 개인정보·민감정보·비공개 자료를 포함하지 않았습니다.
- [ ] 기존 카테고리·하위 카테고리와 중복되지 않음을 확인했습니다.
- [ ] `schemas/hallucination-taxonomy.json` 의 id 규칙(`^[a-z][a-z0-9_]*$`)을 확인했습니다.
- [ ] (가능하면) 아래 명령으로 JSON 사례 검증을 통과했습니다.

```bash
python3 hallu_guard.py taxonomy-validate --case your-case.json
```
