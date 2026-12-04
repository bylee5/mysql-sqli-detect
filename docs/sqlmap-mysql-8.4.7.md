# sqlmap scenario: MySQL 8.4.7

sqlmap 1.10.12#pip, threshold 50, session_burst 5 in 60 s. Benign requests through the app before the runs: 50, detections: 0.

| scenario | sqlmap | time | injected (distinct) | logged | rate | logged only thanks to session_burst | top rules |
|---|---|---|---|---|---|---|---|
| default | found: UNION query; boolean-based blind; error-based; time-based blind | 10s | 33 | 31 | 93.9% | 0 | session_burst 35, comment_short 24, sqlmap_marker 18, union_select 15 |
| boolean | found: boolean-based blind | 6s | 102 | 99 | 97.1% | 0 | session_burst 97, sysinfo 81, blind_extract 75, literal_compare 12 |
| error | found: error-based | 5s | 21 | 20 | 95.2% | 0 | error_gtid 19, concat_marker 19, sqlmap_marker 19, session_burst 17 |
| union | found: UNION query | 5s | 29 | 28 | 96.6% | 0 | comment_short 33, session_burst 31, union_select 25, sqlmap_marker 25 |
| time | found: time-based blind | 56s | 107 | 105 | 98.1% | 0 | time_based 105, blind_subquery 105, session_burst 103, sysinfo 91 |
| stacked | found: stacked queries | 54s | 109 | 107 | 98.2% | 0 | comment_short 107, time_based 105, session_burst 105, stacked 104 |
| string | found: UNION query; boolean-based blind; error-based | 6s | 30 | 29 | 96.7% | 2 | session_burst 26, comment_short 22, sqlmap_marker 16, union_select 15 |
| like | found: UNION query; boolean-based blind; error-based | 6s | 42 | 32 | 76.2% | 2 | session_burst 30, comment_short 27, sqlmap_marker 16, union_select 15 |
| orderby | found: boolean-based blind; error-based; time-based blind | 8s | 32 | 30 | 93.8% | 3 | session_burst 29, error_gtid 15, concat_marker 15, sqlmap_marker 15 |
| blind_bool | found: boolean-based blind | 7s | 102 | 99 | 97.1% | 0 | session_burst 97, sysinfo 81, blind_extract 75, literal_compare 12 |
| level5 | found: UNION query; boolean-based blind; error-based; time-based blind | 8s | 31 | 29 | 93.5% | 0 | session_burst 33, comment_short 21, sqlmap_marker 16, union_select 15 |
| dump | found: UNION query | 12s | 32 | 31 | 96.9% | 0 | comment_short 36, session_burst 34, union_select 28, union_padding 28 |
| dump_blind | found: boolean-based blind | 6s | 290 | 287 | 99.0% | 2 | session_burst 285, blind_extract 261, sysinfo 109, literal_compare 12 |
| tamper_space2comment | found: UNION query; boolean-based blind | 6s | 51 | 49 | 96.1% | 0 | comment_glued 49, session_burst 47, union_select 36, union_padding 35 |
| tamper_between_randomcase | found: UNION query; boolean-based blind | 6s | 24 | 22 | 91.7% | 0 | session_burst 29, comment_short 26, union_select 20, union_padding 20 |
| tamper_versioned | found: UNION query; boolean-based blind | 6s | 32 | 31 | 96.9% | 0 | version_comment 30, session_burst 28, comment_short 25, union_select 19 |
| tamper_charunicode | found: UNION query; boolean-based blind | 6s | 33 | 31 | 93.9% | 2 | session_burst 29, comment_short 26, union_select 19, sqlmap_marker 19 |
| tamper_hex | found: UNION query; boolean-based blind; error-based | 8s | 23 | 21 | 91.3% | 0 | session_burst 25, comment_short 21, sqlmap_marker 16, union_select 15 |

Total: 1081/1123 = 96.3% of the distinct injected statements logged.

Plugin status after the runs: Sqli_detect_dropped: 0, Sqli_detect_writes_failed: 0.

## Statements not logged (up to 15 per scenario)

### default (2)

```sql
SELECT id, name, price FROM items WHERE id=1"(.),,).'.
SELECT id, name, price FROM items WHERE id=1'AUMCVS<'">)pOuWwS
```

### boolean (3)

```sql
SELECT id, name, price FROM items WHERE id=1'vJPrqq<'">)tXrJug
SELECT id, name, price FROM items WHERE id=1 AND AURORA_VERSION() LIKE 0x25
SELECT id, name, price FROM items WHERE id=1 AND 1093=CONVERT(1093 USING utf8mb4)
```

### error (1)

```sql
SELECT id, name, price FROM items WHERE id=1'sYfxdh<'">)hbHiMk
```

### union (1)

```sql
SELECT id, name, price FROM items WHERE id=1'AQPtRP<'">)EHtfvN
```

### time (2)

```sql
SELECT id FROM items WHERE id=1'()(,.(,."
SELECT id FROM items WHERE id=1'MQBOxj<'">)tUhRTe
```

### stacked (2)

```sql
SELECT id, name FROM items WHERE id=1.')).)((("
SELECT id, name FROM items WHERE id=1'NHqEuz<'">)dRxqVa
```

### string (1)

```sql
SELECT id, username FROM users WHERE username='alice'ZyKcSu<'">)cSAMSn'
```

### like (10)

```sql
SELECT id, name FROM items WHERE name LIKE '%Dune.("))'()()%'
SELECT id, name FROM items WHERE name LIKE '%Dune'ydfGWh<'">)hgRTAP%'
SELECT id, name FROM items WHERE name LIKE '%Dune) AND 8378=1994 AND (2814=2814%'
SELECT id, name FROM items WHERE name LIKE '%Dune) AND 6977=6977 AND (3786=3786%'
SELECT id, name FROM items WHERE name LIKE '%Dune AND 3610=5762%'
SELECT id, name FROM items WHERE name LIKE '%Dune AND 6977=6977%'
SELECT id, name FROM items WHERE name LIKE '%Dune AND 2282=6370-- Xkrw%'
SELECT id, name FROM items WHERE name LIKE '%Dune AND 6977=6977-- ZujJ%'
SELECT id, name FROM items WHERE name LIKE '%(SELECT (CASE WHEN (3952=6490) THEN 0x44756e65 ELSE (SELECT 6490 UNION SELECT 7876) END))%'
SELECT id, name FROM items WHERE name LIKE '%(SELECT (CASE WHEN (2589=2589) THEN 0x44756e65 ELSE (SELECT 8539 UNION SELECT 7815) END))%'
```

### orderby (2)

```sql
SELECT id, name FROM items ORDER BY id'VqNxwU<'">)UKIsvL
SELECT id, name FROM items ORDER BY id') AND 3115=3528 AND ('pDmV'='pDmV
```

### blind_bool (3)

```sql
SELECT id FROM items WHERE id=1'rZmgpT<'">)NnCOqz
SELECT id FROM items WHERE id=1 AND AURORA_VERSION() LIKE 0x25
SELECT id FROM items WHERE id=1 AND 8922=CONVERT(8922 USING utf8mb4)
```

### level5 (2)

```sql
SELECT id, name, price FROM items WHERE id=1.."')),((,
SELECT id, name, price FROM items WHERE id=1'oYijlN<'">)uiPnLO
```

### dump (1)

```sql
SELECT id, name, price FROM items WHERE id=1'sIZUqO<'">)PKREzu
```

### dump_blind (3)

```sql
SELECT id FROM items WHERE id=1'jKYTKg<'">)rEeNzi
SELECT id FROM items WHERE id=1 AND AURORA_VERSION() LIKE 0x25
SELECT id FROM items WHERE id=1 AND 6216=CONVERT(6216 USING utf8mb4)
```

### tamper_space2comment (2)

```sql
SELECT id, name, price FROM items WHERE id=1()'".,,))(
SELECT id, name, price FROM items WHERE id=1'JUYfMi<'">)efIkxi
```

### tamper_between_randomcase (2)

```sql
SELECT id, name, price FROM items WHERE id=1',)...))("
SELECT id, name, price FROM items WHERE id=1'eNiBBM<'">)GdIdQt
```

### tamper_versioned (1)

```sql
SELECT id, name, price FROM items WHERE id=1'kQNmGC<'">)OuUmjy
```

### tamper_charunicode (2)

```sql
SELECT id, username FROM users WHERE username='alice(,,),)),"''
SELECT id, username FROM users WHERE username='alice'EHAAla<'">)sfRYSa'
```

### tamper_hex (2)

```sql
SELECT id, name, price FROM items WHERE id=1.(",.,',()
SELECT id, name, price FROM items WHERE id=1'MMmQUZ<'">)QSaawb
```

