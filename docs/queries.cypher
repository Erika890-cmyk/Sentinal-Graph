// SentinelGraph: five starter queries for Neo4j Browser (http://localhost:7474)
//
// Run these two lines first, one at a time. They set the dataset and the user to look at.
// Change 'synthetic' to 'real_sample' to query the real data.
//
//   :param ds => 'synthetic'
//   :param user => 'U168@DOM1'

 Q1. Users who reached the most different computers (lateral-movement candidates)
MATCH (u:User {dataset: $ds})-[:LOGGED_IN]->(c:Computer)
WHERE NOT u.is_machine
RETURN u.name AS user, count(c) AS computers
ORDER BY computers DESC
LIMIT 10;


Q2. Failed-login hubs: users with the most failed logins
MATCH (u:User {dataset: $ds})-[e:LOGGED_IN]->()
WHERE NOT u.is_machine
RETURN u.name AS user, sum(e.failures) AS failures, sum(e.count) AS logins
ORDER BY failures DESC
LIMIT 10;

Q3. Shared devices: computers used by the most different users
MATCH (u:User {dataset: $ds})-[:LOGGED_IN]->(c:Computer)
WHERE NOT u.is_machine
RETURN c.name AS computer, count(DISTINCT u) AS users
ORDER BY users DESC
LIMIT 10;

Q4. Picture of one user's connections (switch the result to Graph view)
MATCH p = (u:User {dataset: $ds, name: $user})-[:LOGGED_IN]->(:Computer)
RETURN p
LIMIT 60;

Q5. User-computer pairs with many failures and a high failure share
MATCH (u:User {dataset: $ds})-[e:LOGGED_IN]->(c:Computer)
WHERE e.failures >= 5 AND e.failures * 1.0 / e.count > 0.3
RETURN u.name AS user, c.name AS computer, e.failures AS failures, e.count AS logins
ORDER BY failures DESC
LIMIT 20;
