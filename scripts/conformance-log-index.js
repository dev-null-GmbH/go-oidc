// The release's /api/log/{id} query sorts by millisecond. Put each block start
// ahead of results in the same millisecond in the isolated fixture database.
db.getSiblingDB("test_suite").getCollection("EVENT_LOG").createIndex(
    { testId: 1, time: 1, startBlock: -1 },
    { name: "oidf_test_time_start" }
);
