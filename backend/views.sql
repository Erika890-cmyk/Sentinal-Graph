-- SentinalGraph: reporting views (Power BI, Excel and the Reports screen read these).
-- Run after load_postgres.py, the rules and risk_score.py have filled the tables. Safe to run again.
-- Apply:  python backend/reports.py --apply-views

CREATE OR REPLACE VIEW failed_logins_by_hour AS
SELECT dataset,
       (time_s / 86400)       AS day,
       ((time_s / 3600) % 24) AS hour,
       COUNT(*) FILTER (WHERE result = 'Fail')    AS failed_logins,
       COUNT(*) FILTER (WHERE result = 'Success') AS successful_logins
FROM auth_events
WHERE orientation = 'LogOn'
GROUP BY dataset, (time_s / 86400), ((time_s / 3600) % 24);

CREATE OR REPLACE VIEW alerts_by_rule AS
SELECT dataset, rule, mitre, COUNT(*) AS alerts, MAX(score) AS max_points
FROM alerts
GROUP BY dataset, rule, mitre;

CREATE OR REPLACE VIEW alerts_by_day AS
SELECT dataset, (window_start_s / 86400) AS day, COUNT(*) AS alerts
FROM alerts
GROUP BY dataset, (window_start_s / 86400);

CREATE OR REPLACE VIEW top_risky_users AS
SELECT dataset, entity_type, entity_name,
       MAX(score)  AS highest_score,
       COUNT(*)    AS incidents,
       MAX(level)  AS level_sort_hint
FROM incidents
GROUP BY dataset, entity_type, entity_name
ORDER BY highest_score DESC, incidents DESC;

CREATE OR REPLACE VIEW incidents_by_level AS
SELECT dataset, level, COUNT(*) AS incidents
FROM incidents
GROUP BY dataset, level;