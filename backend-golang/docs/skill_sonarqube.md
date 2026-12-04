# SonarQube Remediation & Clean Code Engineering Guide for Go

This document serves as the standard technical reference and skill specification for **Software Engineers** and **AI Agents** to identify, prevent, and remediate SonarQube static analysis findings and maintain Clean Code compliance across Go codebases according to enterprise Clean Architecture standards.

---

## 📌 1. SonarQube Rule Matrix & Specifications

| Rule ID | Category | Severity | Constraint / Threshold | Target Artifacts |
|---|---|---|---|---|
| **`go:S117`** | Code Smell (Naming) | Minor / Major | `^(_|[a-zA-Z0-9]+)$` (Strict `camelCase`) | Function parameters, local variables |
| **`go:S100`** | Code Smell (Naming) | Minor / Major | `^(_|[a-zA-Z0-9]+)$` (Strict `PascalCase` / `camelCase`) | Functions, methods, unit test functions (`TestXxx`) |
| **`go:S3776`** | Code Smell (Complexity) | Critical | Cognitive Complexity ≤ **15** | Functions and methods |
| **`go:S107`** | Code Smell (Design) | Major | Maximum **7** parameters per function | Function and method signatures |
| **`go:S1192`** | Code Smell (Design) | Critical | Duplicated string literals (≥ 3 occurrences) | String constants |
| **`go:S1128`** | Code Smell (Clarity) | Minor | Redundant `else` / `else if` after `return`/`break` | Control flow blocks |
| **`go:S125`** | Code Smell (Hygiene) | Minor | Commented-out dead code blocks | All `.go` source files |
| **`go:S8196`** | Code Smell (Design) | Minor | Single-method interfaces must use `-er` suffix | Domain ports, usecase interfaces |
| **PRD §6.2 / §6.3** | Serialization | Critical | Strict `camelCase` for JSON payload mapping | Struct tags on DTOs and entities (`json:"camelCase"`) |
| **Idiomatic Go** | Maintainability | Minor | Consistent receiver type (prefer pointer `(r *T)`) | Method receivers |
| **Idiomatic Go** | Hygiene | Minor | Do not shadow standard library package names | Variable and parameter identifiers |
| **Resource Leak** | Reliability | Major | Avoid `defer resource.Close()` inside `for` loops | File, socket, and database operations |
| **Concurrency** | Reliability | Critical | Always `defer mutex.Unlock()` immediately after `Lock()` | Concurrent routines and sync guards |
| **Safety Standard** | Security & Ops | Critical | Safe `SELECT` by default; log `ALERT QUERY` on DML/DDL | Database queries & repositories |

---

## 🔍 2. Detailed Technical Rules & Remediation Patterns

### 2.1. `go:S117` — Parameter and Local Variable Identifier Naming
SonarQube enforces strict variable naming conventions. Underscores (`_`) inside identifier names (i.e., `snake_case`) are prohibited in Go functions and methods.

#### ❌ Anti-Pattern (Non-Compliant):
```go
// Example 1: Usecase layer variables
func (uc *DefaultRekonH1Usecase) ProcessTransactions(ctx context.Context, tx_date string, get_ip domain.MapMachineRBNM) error {
    count_data := fmt.Sprintf("[%d/%d]", 1, 100)
    seq_no_send := "00123"
    msg_out := fmt.Sprintf("Processing: %s", tx_date)
    match_data_tmp := strings.Split(msg_out, "|")
    json_value, _ := json.Marshal(match_data_tmp)
    // ...
}

// Example 2: Controller & logger utility variables
func SetupFolderAndFile() {
    filename_job := logDir + "job.log"
    log_rekon_h0 := logDir + "rekon_h0.log"
    // ...
}
```

#### ✅ Compliant Pattern (Remediated):
```go
// Example 1: Usecase layer variables
func (uc *DefaultRekonH1Usecase) ProcessTransactions(ctx context.Context, txDate string, getIP domain.MapMachineRBNM) error {
    countData := fmt.Sprintf("[%d/%d]", 1, 100)
    seqNoSend := "00123"
    msgOut := fmt.Sprintf("Processing: %s", txDate)
    matchDataTmp := strings.Split(msgOut, "|")
    jsonValue, _ := json.Marshal(matchDataTmp)
    // ...
}

// Example 2: Controller & logger utility variables
func SetupFolderAndFile() {
    filenameJob := logDir + "job.log"
    logRekonH0 := logDir + "rekon_h0.log"
    // ...
}
```

---

### 2.2. `go:S100` — Function, Method, and Unit Test Naming
Function names and test functions MUST NOT contain underscores (`_`). Using underscores causes CI/CD pipeline quality gate failures under rule `go:S100`.

#### ❌ Anti-Pattern (Non-Compliant):
```go
// Application Functions
func Housekeeping_file() { ... }
func AllProcessReconBulk_lastday() { ... }
func parsingH0_Bnm(...) { ... }

// Unit Test Functions
func TestRecheckH1_SuccessFlow(t *testing.T) { ... }
func TestCacheUsecase_SetCacheRedis(t *testing.T) { ... }
func TestMigrationUsecase_Migration(t *testing.T) { ... }
```

#### ✅ Compliant Pattern (Remediated):
```go
// Application Functions
func HousekeepingFile() { ... }
func AllProcessReconBulkLastDay() { ... }
func parsingH0Bnm(...) { ... }

// Unit Test Functions
func TestRecheckH1SuccessFlow(t *testing.T) { ... }
func TestCacheUsecaseSetCacheRedis(t *testing.T) { ... }
func TestMigrationUsecaseMigration(t *testing.T) { ... }
```

---

### 2.3. `go:S3776` — Cognitive Complexity Reduction (Threshold ≤ 15)
Cognitive Complexity measures how difficult the control flow of a function is to understand. Functions with high complexity (> 15) must be broken down using:
1. **Method Decomposition**: Extract nested loops and multi-step parsing logic into atomic helper methods.
2. **Guard Clauses (Early Returns)**: Invert `if` conditions to return early and avoid deeply nested blocks.
3. **Predicate Helpers**: Extract complex boolean logic into dedicated boolean functions.

#### ❌ Anti-Pattern (Non-Compliant — Complexity > 100):
```go
func (uc *ParseH0Class) parsingH0Bnm(...) ([]domain.ReconH0, int, error) {
    for i := 0; i < len(content); i++ {
        if strings.Contains(content[i], criticalFlag) {
            if i - limit < 0 { continue }
            if strings.Contains(content[i-1], "RESPON") {
                for _, v := range responList {
                    if strings.Contains(...) {
                        if strings.Contains(content[i-8], "TANGGAL:") {
                            // 100+ lines of nested field extraction, regex, time parsing, exclusions...
                        }
                    }
                }
            }
        }
    }
}
```

#### ✅ Compliant Pattern (Remediated — Complexity ≤ 7 per function):
```go
// 1. Clean orchestration loop
func (uc *ParseH0Class) parsingH0Bnm(p parseH0Params, out []domain.ReconH0) ([]domain.ReconH0, int, error) {
    tmpCache := 0
    passTreshold := true

    for i := 0; i < len(p.content); i++ {
        if !strings.Contains(p.content[i], uc.PrimaryFlagCritical[0].(string)) {
            continue
        }
        if i-uc.LimitTreshold < 0 {
            utils.WriteLogRekonError("", logTagRekonH0, "", "", "", "", errors.New("ejlog terpotong, continue"))
            continue
        }

        tmpCache = i
        matched, rec, pass, err := uc.parseBnmRecord(p.content, i, p)
        if err != nil {
            return nil, p.rowCache + tmpCache, err
        }
        if !pass {
            passTreshold = false
            break
        }
        if matched && rec != nil {
            out = append(out, *rec)
        }
    }

    if !passTreshold {
        tmpCache = uc.rollbackBnmCache(p.content, tmpCache)
    }

    p.rowCache += tmpCache
    return out, p.rowCache, nil
}

// 2. Focused extraction helper
func (uc *ParseH0Class) parseBnmRecord(content []string, i int, p parseH0Params) (bool, *domain.ReconH0, bool, error) {
    // Isolated record validation & parsing logic
}
```

---

### 2.4. `go:S107` — Function Parameter Object Pattern (Limit ≤ 7 Parameters)
Functions or methods accepting more than 7 parameters violate rule `go:S107`. Group cohesive parameters into a dedicated parameter struct (`Params` / `Request` object).

#### ❌ Anti-Pattern (Non-Compliant — 9 parameters):
```go
func (uc *ParseH0Class) parsingH0Bnm(
    tid string,
    tresholdTime string,
    rowCache int,
    content []string,
    out []domain.ReconH0,
    hourTreshold int,
    minuteTreshold int,
    brand string,
    jenisMesin string,
) ([]domain.ReconH0, int, error)
```

#### ✅ Compliant Pattern (Remediated — 2 parameters):
```go
type parseH0Params struct {
    tid            string
    tresholdTime   string
    rowCache       int
    content        []string
    hourTreshold   int
    minuteTreshold int
    brand          string
    jenisMesin     string
}

func (uc *ParseH0Class) parsingH0Bnm(p parseH0Params, out []domain.ReconH0) ([]domain.ReconH0, int, error)
```

---

### 2.5. `go:S1192` — Literal Duplication & Constant Extraction
Duplicating string literals three or more times creates maintenance hazards and violates DRY principles. Extract duplicated literals into package-level constants.

#### ❌ Anti-Pattern (Non-Compliant):
```go
utils.WriteJobLoggerInfo("", "", "Job finished "+elapsed.String())
// ...
utils.WriteJobLoggerInfo("", "", "Job finished "+elapsed.String())
// ...
utils.WriteJobLoggerInfo("", "", "Job finished "+elapsed.String())
```

#### ✅ Compliant Pattern (Remediated):
```go
const (
    msgJobFinished             = "Job finished "
    msgGenCacheFileTrxFinished = "Generated Cache file trx finished "
    msgFailedMarshal           = "failed to marshal."
    dateFormatCompact          = "20060102"
    prefixTanggal              = "TANGGAL:"
    prefixWaktu                = "WAKTU:"
    prefixNoRef                = "NO.REF:"
    prefixRespon               = "RESPON:"
)

utils.WriteJobLoggerInfo("", "", msgJobFinished+elapsed.String())
```

---

### 2.6. `go:S1128` — Redundant `else` Elimination
Remove unnecessary `else` or `else if` branches when the preceding `if` block always terminates execution (`return`, `break`, `continue`, `panic`).

#### ❌ Anti-Pattern:
```go
if condition {
    return true, nil
} else {
    return false, nil
}
```

#### ✅ Compliant Pattern:
```go
if condition {
    return true, nil
}
return false, nil
```

---

### 2.7. Variable Shadowing & Code Hygiene (`go:S125`)
1. **Never shadow standard library packages**: Avoid using variable names like `json`, `url`, `errors`, `context`, `time`, or `strings`. Use descriptive names such as `cfgMap`, `rawJSON`, `ctx`, `now`, `err`.
2. **Purge dead code (`go:S125`)**: Remove commented-out code blocks completely rather than leaving unused code in the repository.

#### ❌ Anti-Pattern:
```go
json, err := utils.LoadConfigJson("./config.json") // Shadows standard "encoding/json"

// func DeprecatedSearch(...) {
//     ...
// }
```

#### ✅ Compliant Pattern:
```go
cfgMap, err := utils.LoadConfigJson("./config.json")
```

---

### 2.8. PRD §6.2 & §6.3 — Struct Field and JSON Tag Standards
1. Struct fields MUST use `PascalCase`.
2. JSON serialization tags MUST strictly follow `camelCase` for consistency with API contracts and frontend/mobile consumers.

#### ❌ Anti-Pattern (Non-Compliant):
```go
type ReconH0 struct {
    Id_ba       int       `json:"id_ba"`
    Trx_time    time.Time `json:"trx_time"`
    Terminal_id string    `json:"terminal_id"`
    Account_no  string    `json:"account_no"`
}
```

#### ✅ Compliant Pattern (Remediated):
```go
type ReconH0 struct {
    IdBa       int       `json:"idBa"`
    TrxTime    time.Time `json:"trxTime"`
    TerminalID string    `json:"terminalId"`
    AccountNo  string    `json:"accountNo"`

    // Optional: Deprecated alias fields for backward compatibility during phased migration
    Id_ba       int       `json:"id_ba,omitempty"`
    Trx_time    time.Time `json:"trx_time,omitempty"`
    Terminal_id string    `json:"terminal_id,omitempty"`
    Account_no  string    `json:"account_no,omitempty"`
}
```

---

### 2.9. Method Receiver Naming & Consistency Standards
1. Do not use generic or ambiguous receiver names like `db`, `this`, `self`, or `me`. Use a 1–2 letter abbreviation representing the struct type (e.g. `(r *Repository)`, `(uc *Usecase)`).
2. **Receiver Consistency**: Do not mix value receivers `(uc MyUsecase)` and pointer receivers `(uc *MyUsecase)` for the same type. Prefer pointer receivers throughout.

---

### 2.10. Resource Management & `defer` in Loops Anti-Pattern
In Go, `defer` statements inside a `for` loop do NOT execute at the end of each iteration; they accumulate and only execute when the enclosing function returns. When opening files or connections in a loop, this leads to **file descriptor exhaustion** or resource leaks.

#### ❌ Anti-Pattern (Resource Leak in Loop):
```go
for _, host := range listHost {
    file, err := os.Open(fn)
    if err != nil { continue }
    defer file.Close() // Bug: Does not close until InsertCashRekonH1Redis returns!

    // scan & process...
}
```

#### ✅ Compliant Pattern (Extracted File Processor):
```go
for _, host := range listHost {
    fn := request.DirPathController + fmt.Sprintf("reportcashrekon_%s_%s.txt", host, txDate)
    if err := uc.processHostReportFile(ctx, fn, keyCacheDate, ttl); err != nil {
        return err
    }
}

func (uc *DefaultRekonH1Usecase) processHostReportFile(ctx context.Context, fn string, keyCacheDate string, ttl int64) error {
    file, err := os.Open(fn)
    if err != nil {
        return nil
    }
    defer file.Close() // Correct: Closes immediately when function returns

    // scan & process...
    return nil
}
```

---

### 2.11. Mutex Hygiene & Deadlock Prevention
When using `sync.Mutex` or `sync.RWMutex`:
1. Always place `defer mutex.Unlock()` immediately after `mutex.Lock()`.
2. Never exit a function via early return without unlocking the mutex, which causes permanent deadlocks.

#### ❌ Anti-Pattern (Deadlock on Error):
```go
func readSource(...) {
    defer wg.Done()
    mutex.Lock()

    ej, f, err := NewSourceEj(filename)
    if err != nil {
        return // Bug: mutex remains LOCKED forever!
    }
    defer f.Close()
    // ...
    mutex.Unlock()
}
```

#### ✅ Compliant Pattern:
```go
func readSource(...) {
    defer wg.Done()

    mutex.Lock()
    defer mutex.Unlock() // Correct: Guaranteed to unlock on any return path

    ej, f, err := NewSourceEj(filename)
    if err != nil {
        return
    }
    defer f.Close()
    // ...
}
```

---

### 2.12. Concurrent Worker & Task Decomposition Pattern
When executing batch jobs with worker pools, decomposing the outer loop into modular helpers keeps Cognitive Complexity (`go:S3776`) ≤ 7 and Parameter Count (`go:S107`) ≤ 5:

```
┌────────────────────────────────────────────────────────┐
│  AllBrandRecheckBnmMultithread (Orchestration Loop)    │
│  - Parses Date & reads config                          │
│  - Iterates over DB pages/batches                      │
└──────────────────────────┬─────────────────────────────┘
                           │
                           ▼
┌────────────────────────────────────────────────────────┐
│  processNfsBatch(ctx, machines, params)                │
│  - Initializes WorkerPool & WaitGroup                  │
│  - Dispatches tasks to workers & collects results      │
└──────────────────────────┬─────────────────────────────┘
                           │
                           ▼
┌────────────────────────────────────────────────────────┐
│  processSingleNfsMachine(ctx, id, total, m, params)    │
│  - Formats SeqNo and builds DTO                        │
│  - Invokes FindDataByNoReff & delegates DB save        │
└──────────────────────────┬─────────────────────────────┘
                           │
                           ▼
┌────────────────────────────────────────────────────────┐
│  saveNfsMatchResult(ctx, trxDate, uuid, id, status...) │
│  - Updates DB status & formats result channel message  │
└────────────────────────────────────────────────────────┘
```

---

### 2.13. Database Mutation Safety & Alert Logging Standard
In compliance with enterprise data safety guidelines:
1. Default to `SELECT` queries for read operations.
2. For any mutation query (`UPDATE`, `DELETE`, `DROP`, `ALTER`, or DML/DDL execution), always log a structured `ALERT QUERY` (Warn level) before or during execution.

#### ✅ Compliant Pattern:
```go
utils.WriteJobLoggerWarn(
    "",
    "",
    fmt.Sprintf("ALERT QUERY: UPDATE %s SET status=? WHERE uuid=?", tableName),
)
result, err := r.db.ExecContext(ctx, query, args...)
```

---

### 2.14. Line Parsing & Token Matching Decomposition (`go:S3776`)
In stream or line-by-line file scanners (`bufio.Scanner`, `strings.Split`), matching multiple tokens with nested checks causes exponential cognitive complexity spikes.

#### ❌ Anti-Pattern (Nested Scanner Logic):
```go
func (ej *SourceEj) endErKeyword(i int) (int, string) {
    var row int
    file, err := os.Open(ej.fn)
    if err != nil { return 0, "" }
    defer file.Close()

    sc := bufio.NewScanner(file)
    for sc.Scan() {
        row++
        if row == i {
            i++
            ejlogNoSpace := models.SpaceStringsBuilder(sc.Text())
            for _, k := range models.EndErKeyword() {
                if strings.Contains(ejlogNoSpace, k) {
                    rt := strings.Split(ejlogNoSpace, k)[1]
                    if rt == "" {
                        rt = "0"
                    }
                    return i, rt
                }
            }
        }
    }
    return 0, ""
}
```

#### ✅ Compliant Pattern (Extracted Line Matcher + Guard Clause):
```go
func matchEndErKeyword(line string) (string, bool) {
    ejlogNoSpace := models.SpaceStringsBuilder(line)
    for _, k := range models.EndErKeyword() {
        if strings.Contains(ejlogNoSpace, k) {
            rt := strings.Split(ejlogNoSpace, k)[1]
            if rt == "" {
                rt = "0"
            }
            return rt, true
        }
    }
    return "", false
}

func (ej *SourceEj) endErKeyword(i int) (int, string) {
    var row int
    file, err := os.Open(ej.fn)
    if err != nil {
        fmt.Println(logTagNewSourceEj, err.Error())
        return 0, ""
    }
    defer file.Close()

    sc := bufio.NewScanner(file)
    for sc.Scan() {
        row++
        if row != i {
            continue
        }
        if rt, ok := matchEndErKeyword(sc.Text()); ok {
            return i + 1, rt
        }
    }
    return 0, ""
}
```

---

### 2.15. Hash Set Optimization for Deduplication (`O(1)` Lookups)
When filtering candidate records against existing database entities inside nested iteration loops, do not perform nested loops over slices (`O(N * M)` time complexity and high Cognitive Complexity). Pre-build a `map[string]struct{}` hash set for $O(1)$ constant-time lookup.

#### ❌ Anti-Pattern (Nested Slice Iteration):
```go
for _, line := range lines {
    tmp := parse(line)
    for _, existing := range dataExisting {
        if existing.Kodetx == tmp.Kodetx && existing.Respon == tmp.Respon &&
            existing.Fitur == tmp.Fitur && existing.Summary == tmp.Summary {
            continue
        }
    }
    dtStore = append(dtStore, tmp)
}
```

#### ✅ Compliant Pattern (Hash Set Lookup):
```go
func buildExistingSet(existing []domain.MasterKodetxRespon) map[string]struct{} {
    set := make(map[string]struct{}, len(existing))
    for _, item := range existing {
        key := fmt.Sprintf("%s|%s|%s|%s", item.Kodetx, item.Respon, item.Fitur, item.Summary)
        set[key] = struct{}{}
    }
    return set
}

// In line parser:
key := fmt.Sprintf("%s|%s|%s|%s", item.Kodetx, item.Respon, item.Fitur, item.Summary)
if _, exists := existingSet[key]; exists {
    return domain.MasterKodetxRespon{}, false
}
```

---

### 2.16. Package-Level Alert Query Constant Convention (`go:S1192`)
To satisfy both the enterprise **Database Mutation Alerting** standard and SonarQube `go:S1192` (zero literal duplication), all repository files mutating data must define and share package-level constants:

```go
const (
    logAlertQuery   = "ALERT QUERY"
    logActionUpdate = "UPDATE"
    logActionDelete = "DELETE"
    logDbRekonH1Bnm = "rekonh1_bnm"
)

utils.JobLogger.Warn().
    Str("action", logActionUpdate).
    Str("database", logDbRekonH1Bnm).
    Str("query", q).
    Msg(logAlertQuery)
```

---

### 2.17. Module Name Alignment (`go.mod`)
Ensure the module declaration in `go.mod` matches the official service name (e.g., `module ejtransformer`). All internal imports must reflect this root path:
```go
import (
    "ejtransformer/cmd"
    "ejtransformer/config"
    "ejtransformer/internal/domain"
    "ejtransformer/internal/dto"
    "ejtransformer/internal/repository"
    "ejtransformer/internal/usecases"
    "ejtransformer/utils"
)
```

---

### 2.18. Backward Scan & Multi-Field Parser Decomposition Pattern (`go:S3776`)
When parsing multi-line transaction logs (such as ATM EJ logs) where transactions terminate with a keyword and details are located on preceding lines, scanning backward in a single loop with dozens of `if` checks leads to massive Cognitive Complexity (> 50).

Decompose the backward scan into:
1. **Extraction State Struct**: Encapsulates intermediate extracted fields (`withdrawalFields`).
2. **Atomic Token Extractors**: Isolated functions for individual field types (`parseResponField`, `parseAmountField`, `parseAtmAndNorefField`, `parseTanggalWaktuField`).
3. **Single Line Evaluator**: Runs each extractor on a single line and checks termination criteria (`isWithdrawalStopLine`).
4. **Domain Builder**: Constructs the final domain entity from the populated state struct.

#### ❌ Anti-Pattern (Cognitive Complexity > 50):
```go
func extractWithdrawalItem(lines []string, i int, ...) (domain.ParseEjlogElasticDomain, bool) {
    for x := i - 1; x >= 0; x-- {
        if strings.Contains(...) { break }
        if strings.Contains(line, prefixRespon) {
            // nested colon index, length check, slice...
        }
        if strings.Contains(line, prefixAmount) && !strings.Contains(lower, "entryamount") {
            // nested colon index, trim RP...
        }
        if strings.Contains(line, prefixAtmid) && strings.Contains(line, prefixNoref) {
            // nested index calculations, slicing...
        }
        if strings.Contains(line, prefixTanggal) && strings.Contains(line, prefixWaktu) {
            // nested date time concatenation...
            break
        }
    }
    // 50+ lines constructing domain object
}
```

#### ✅ Compliant Pattern (Cognitive Complexity ≤ 3 per function):
```go
type withdrawalFields struct {
    respon, responFull, amount, kodetx, rekening, card, atmid, noref, datetrx string
}

func parseSingleWithdrawalLine(lineClean string, fields *withdrawalFields) bool {
    lineLower := strings.ToLower(lineClean)
    parseResponField(lineClean, fields)
    parseAmountField(lineClean, lineLower, fields)
    if val, ok := extractValueAfterColon(lineClean, prefixKeywordCard); ok { fields.card = val }
    if val, ok := extractValueAfterColon(lineClean, prefixKeywordRek); ok { fields.rekening = val }
    if val, ok := extractValueAfterColon(lineClean, prefixKeywordKodetx); ok { fields.kodetx = val }
    parseAtmAndNorefField(lineClean, fields)
    return parseTanggalWaktuField(lineClean, fields)
}

func (uc *DefaultDynamicParsingUsecase) extractWithdrawalItem(lines []string, i int, ...) (domain.ParseEjlogElasticDomain, bool) {
    if i-8 < 0 { return domain.ParseEjlogElasticDomain{}, false }
    var fields withdrawalFields
    for x := i - 1; x >= 0; x-- {
        lineClean := strings.ReplaceAll(lines[x], " ", "")
        if isWithdrawalStopLine(strings.ToLower(lineClean)) { break }
        if parseSingleWithdrawalLine(lineClean, &fields) { break }
    }
    return uc.buildWithdrawalDomain(lines[i], i+1, atm, replacer, fields), true
}
```

---

### 2.19. Multi-Evaluator Decomposition for Matchers & Verifiers (`go:S3776`)
When verifying transaction attributes (e.g. matching amounts, response codes, or keywords) across multiple transaction categories (e.g. Regular vs Emergency Receipt), avoid combining category branches inside scanner loops.

Extract separate matcher functions with early returns:
- `matchStandardAmount(line, expected)`
- `matchEmergencyReceiptAmount(line, expected, endKeywords)`
- `evaluateAmountLine(line, isEmergency, expected, endKeywords)`

This ensures the outer loop remains a linear scan with Cognitive Complexity ≤ 4.

---

## 🤖 3. AI Agent & Engineer Remediation Playbook

When addressing SonarQube issues or performing a code review:

### Step 1: Issue Classification
Analyze the SonarQube report and group issues by rule:
- **Complexity (`go:S3776`)**: Identify deeply nested methods; plan extraction into helper functions and guard clauses.
- **Parameter Count (`go:S107`)**: Group parameter lists > 7 into cohesive parameter structs.
- **Identifier Naming (`go:S117`, `go:S100`)**: Identify target symbols in parameters, variables, methods, and tests.
- **Duplication (`go:S1192`)**: Consolidate repeated string literals into top-level constants.
- **Hygiene (`go:S125`, `go:S1128`)**: Purge dead code and eliminate redundant `else` branches.
- **Resource Management**: Check for `defer` in loops and missing mutex unlocks.
- **Serialization**: Check `json:` tag compliance on domain entities and DTOs.

### Step 2: Safe Refactoring
1. Decompose complex methods iteratively while maintaining exact operational semantics and return values.
2. Apply `camelCase` / `PascalCase` conversions without changing business logic or runtime semantics.
3. Group function parameters into parameter structs without affecting external caller expectations.
4. Extract all duplicate string constants to package-level `const` blocks.
5. Encapsulate file operations in dedicated functions to ensure immediate file descriptor closure.

### Step 3: Automated Verification
Execute the test and build suite to guarantee zero regression:
```bash
# 1. Run all unit tests
make test
# or: go test -v ./...

# 2. Compile binaries and verify build-time flags
make build

# 3. Test CLI subcommands
./bin/ejtransformer version
```

### Step 4: Tracking & Documentation
Record all remediation actions, modified files, and test results in the master architecture plan (`storage/plan.md`).
