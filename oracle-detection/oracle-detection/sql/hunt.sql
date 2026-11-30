-- Find templates whose code starts with TMP or DEF
SELECT template_code,
       application_short_name,
       template_type_code,
       creation_date,
       created_by,
       last_update_date
FROM  xdo_templates_b
WHERE template_code LIKE 'TMP%'
   OR template_code LIKE 'DEF%'
ORDER BY creation_date DESC;

-- Find the stored template content for those codes
SELECT lob_code,
       lob_type,
       file_name,
       creation_date,
       last_update_date
FROM xdo_lobs
WHERE lob_code LIKE 'TMP%'
   OR lob_code LIKE 'DEF%'
ORDER BY creation_date DESC;

-- List templates created during the exploitation window
SELECT template_code, creation_date, created_by
FROM  xdo_templates_b
WHERE creation_date BETWEEN DATE '2025-07-01' AND DATE '2025-10-15'
ORDER BY creation_date;
