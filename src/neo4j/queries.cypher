la contrainte d'unicité
CREATE CONSTRAINT host_key_unique IF NOT EXISTS
FOR (h:Host)
REQUIRE h.key IS UNIQUE;

verifier les n
MATCH (h:Host)
RETURN count(h) AS total_hosts;


Ensuite, vérifie les relations :
MATCH ()-[r:COMMUNICATES]->()
RETURN count(r) AS total_communications;


Puis vérifie la répartition des communications :
MATCH ()-[r:COMMUNICATES]->()
RETURN r.edge_class AS classification,
       count(r) AS total;


Et enfin, affiche quelques communications :
MATCH (src:Host)-[r:COMMUNICATES]->(dst:Host)
RETURN src, r, dst
LIMIT 25;

/*
====================================================
IOT SENTINEL - NEO4J GRAPH VISUALIZATION QUERIES
====================================================
*/


// ==================================================
// 1. VISUALISATION GENERALE DES COMMUNICATIONS
// ==================================================

MATCH (src:Host)-[r:COMMUNICATES]->(dst:Host)
RETURN src, r, dst
LIMIT 100;


// ==================================================
// 2. VISUALISATION DES COMMUNICATIONS MALVEILLANTES
// ==================================================

MATCH (src:Host)-[r:COMMUNICATES]->(dst:Host)
WHERE r.edge_class = 'malicious'
RETURN src, r, dst
LIMIT 100;


// ==================================================
// 3. TOP 10 DES HOTES LES PLUS ACTIFS
// ==================================================

MATCH (h:Host)
OPTIONAL MATCH (h)-[r:COMMUNICATES]-()
WITH h, count(r) AS total
ORDER BY total DESC
LIMIT 10

MATCH (src:Host)-[rel:COMMUNICATES]->(dst:Host)
WHERE src = h OR dst = h
RETURN src, rel, dst
LIMIT 100;


// ==================================================
// 4. TOP 10 DES HOTES IMPLIQUES DANS LES
//    COMMUNICATIONS MALVEILLANTES
// ==================================================

CALL {
    MATCH (h:Host)-[r:COMMUNICATES]->()
    WHERE r.edge_class = 'malicious'
    RETURN h, count(r) AS total

    UNION ALL

    MATCH ()-[r:COMMUNICATES]->(h:Host)
    WHERE r.edge_class = 'malicious'
    RETURN h, count(r) AS total
}

WITH h, sum(total) AS malicious_count
ORDER BY malicious_count DESC
LIMIT 10

MATCH (src:Host)-[r:COMMUNICATES]->(dst:Host)
WHERE (src = h OR dst = h)
AND r.edge_class = 'malicious'
RETURN src, r, dst
LIMIT 100;


// ==================================================
// 5. VISUALISATION DES COMMUNICATIONS PAR SCENARIO
// ==================================================

MATCH (src:Host)-[r:COMMUNICATES]->(dst:Host)
RETURN src, r, dst
LIMIT 100;


// ==================================================
// 6. VISUALISATION DES COMMUNICATIONS PAR PROTOCOLE
//    (LES 3 PROTOCOLES LES PLUS UTILISES)
// ==================================================

MATCH ()-[r:COMMUNICATES]->()
WITH r.proto AS protocol, count(r) AS total
ORDER BY total DESC
LIMIT 3

WITH collect(protocol) AS protocols

MATCH (src:Host)-[r:COMMUNICATES]->(dst:Host)
WHERE r.proto IN protocols
RETURN src, r, dst
LIMIT 100;


/*
====================================================
END OF IOT SENTINEL GRAPH QUERIES
====================================================
*/
