pub const msg = @import("dns/msg.zig");
pub const parser = @import("dns/parser.zig");
pub const builder = @import("dns/builder.zig");

// Re-export core types
pub const DnsView = msg.DnsView;
pub const DnsFlags = msg.DnsFlags;
pub const Question = parser.Question;
pub const IpAddr = parser.IpAddr;
pub const EcsOption = parser.EcsOption;
pub const OptRecord = parser.OptRecord;
pub const ResourceRecord = parser.ResourceRecord;

// Re-export common constants
pub const HEADER_SIZE = msg.HEADER_SIZE;
pub const TYPE_A = msg.TYPE_A;
pub const TYPE_NS = msg.TYPE_NS;
pub const TYPE_CNAME = msg.TYPE_CNAME;
pub const TYPE_SOA = msg.TYPE_SOA;
pub const TYPE_PTR = msg.TYPE_PTR;
pub const TYPE_MX = msg.TYPE_MX;
pub const TYPE_TXT = msg.TYPE_TXT;
pub const TYPE_AAAA = msg.TYPE_AAAA;
pub const TYPE_SRV = msg.TYPE_SRV;
pub const TYPE_OPT = msg.TYPE_OPT;
pub const TYPE_HTTPS = msg.TYPE_HTTPS;
pub const TYPE_ANY = msg.TYPE_ANY;

pub const CLASS_IN = msg.CLASS_IN;
pub const CLASS_CH = msg.CLASS_CH;
pub const CLASS_HS = msg.CLASS_HS;
pub const CLASS_ANY = msg.CLASS_ANY;

pub const RCODE_NOERROR = msg.RCODE_NOERROR;
pub const RCODE_FORMERR = msg.RCODE_FORMERR;
pub const RCODE_SERVFAIL = msg.RCODE_SERVFAIL;
pub const RCODE_NXDOMAIN = msg.RCODE_NXDOMAIN;
pub const RCODE_NOTIMP = msg.RCODE_NOTIMP;
pub const RCODE_REFUSED = msg.RCODE_REFUSED;

// Re-export parser methods
pub const parseQuestion = parser.parseQuestion;
pub const decompressQname = parser.decompressQname;
pub const DecompressResult = parser.DecompressResult;
pub const skipName = parser.skipName;
pub const findQuestionEnd = parser.findQuestionEnd;
pub const forEachIp = parser.forEachIp;
pub const getMinTtl = parser.getMinTtl;
pub const getEdnsMaxPayload = parser.getEdnsMaxPayload;
pub const hasEdnsOpt = parser.hasEdnsOpt;
pub const hasEdnsOptAt = parser.hasEdnsOptAt;
pub const parseOpt = parser.parseOpt;
pub const parseEcs = parser.parseEcs;

// Re-export builder methods
pub const buildQuery = builder.buildQuery;
pub const buildProbeQuery = builder.buildProbeQuery;
pub const buildHostsReply = builder.buildHostsReply;
pub const buildNxdomain = builder.buildNxdomain;
pub const buildServfail = builder.buildServfail;
pub const buildTc = builder.buildTc;
pub const buildEmptyReply = builder.buildEmptyReply;
pub const decrementTtlInPlace = builder.decrementTtlInPlace;
pub const normalizeTtlInPlace = builder.normalizeTtlInPlace;
pub const setTtlToOne = builder.setTtlToOne;
pub const setIdInPlace = builder.setIdInPlace;
pub const setIdInPlaceBytes = builder.setIdInPlaceBytes;
pub const restoreQuestionCaseInPlace = builder.restoreQuestionCaseInPlace;

test {
    _ = msg;
    _ = parser;
    _ = builder;
}
