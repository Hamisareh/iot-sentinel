// IoT Sentinel - Neo4j queries (run them one at a time in Neo4j Browser: http://localhost:7474)
// Model:  (:Host {key, scenario, ip, flows, malicious_flows, distinct_dst_ips, orig_ip_bytes, is_source, is_hub})
//         -[:COMMUNICATES_WITH {proto, flows, malicious_flows, orig_ip_bytes, resp_ip_bytes,
//                               first_seen, last_seen, edge_class, selection_reason}]->
// Note: flows / distinct_dst_ips stored on Host nodes are computed on the FULL dataset (325 M flows).
//       Counts computed on relationships describe only the exported graph (about 2.7 % of the flows).

// Q1. The 12 hub devices (scanners) with their TRUE number of distinct destinations
MATCH (h:Host) WHERE h.is_hub = true
RETURN h.scenario AS scenario, h.ip AS ip, h.flows AS flows, h.distinct_dst_ips AS distinct_destinations
ORDER BY distinct_destinations DESC;

// Q2. Ratio of distinct destinations per flow (close to 1 = horizontal scan)
MATCH (h:Host) WHERE h.is_hub = true
RETURN h.scenario AS scenario, h.ip AS ip,
       round(100.0 * h.distinct_dst_ips / h.flows, 1) AS pct_flows_to_new_destination
ORDER BY pct_flows_to_new_destination DESC;

// Q3. Distribution of relationships by class in the exported graph
MATCH ()-[r:COMMUNICATES_WITH]->()
RETURN r.edge_class AS edge_class, count(*) AS edges, sum(r.flows) AS flows
ORDER BY edges DESC;

// Q4. Protocol mix by class
MATCH ()-[r:COMMUNICATES_WITH]->()
RETURN r.proto AS proto, r.edge_class AS edge_class, count(*) AS edges
ORDER BY edges DESC;

// Q5. Most contacted hosts (in-degree), excluding nothing
MATCH (:Host)-[r:COMMUNICATES_WITH]->(d:Host)
RETURN d.scenario AS scenario, d.ip AS ip, count(r) AS incoming_edges, sum(r.flows) AS flows
ORDER BY incoming_edges DESC LIMIT 10;

// Q6. Hosts that receive both benign and malicious traffic
MATCH (:Host)-[r:COMMUNICATES_WITH]->(d:Host)
WITH d, collect(DISTINCT r.edge_class) AS classes
WHERE 'benign' IN classes AND 'malicious' IN classes
RETURN d.scenario AS scenario, d.ip AS ip, classes
LIMIT 20;

// Q7. Shortest path between two destinations of the same hub (path goes through the hub)
MATCH (h:Host {key: 'CTU-IoT-Malware-Capture-52-1|192.168.1.197'})-[:COMMUNICATES_WITH]->(x:Host)
WITH x LIMIT 2
WITH collect(x) AS xs
WITH xs[0] AS a, xs[1] AS b
MATCH p = shortestPath((a)-[:COMMUNICATES_WITH*..4]-(b))
RETURN [n IN nodes(p) | n.ip] AS path, length(p) AS hops;

// Q8. Visual: one hub and 25 of its neighbours (use the graph view in Neo4j Browser)
MATCH p = (h:Host {key: 'CTU-IoT-Malware-Capture-52-1|192.168.1.197'})-[:COMMUNICATES_WITH]->(x:Host)
RETURN p LIMIT 25;
