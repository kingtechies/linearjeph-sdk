// The key table of the oracle helpers: one line per tool. A tool added on the server later works through Client.Oracle
// without any change here.

package prophecy

import "context"

type (
	ctxT = context.Context
	optT = OracleOptions
	resT = OracleResult
)

type group struct{ c *Client }

func (g group) run(ctx ctxT, tool string, input any, o []optT) (*resT, error) {
	return g.c.Oracle(ctx, tool, input, o...)
}

// StartTools are the start.* tools.
type StartTools struct{ group }

// Start returns the start.* tools.
func (c *Client) Start() StartTools { return StartTools{group{c}} }

// Start returns the start.* tools of the package-level client.
func Start() StartTools { return StartTools{group{def()}} }

func (g StartTools) Ask(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "start.ask", in, o)
}
func (g StartTools) Topics(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "start.topics", in, o)
}
func (g StartTools) ExplainReport(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "start.explain_report", in, o)
}
func (g StartTools) Glossary(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "start.glossary", in, o)
}
func (g StartTools) Vision(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "start.vision", in, o)
}
func (g StartTools) Brief(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "start.brief", in, o)
}
func (g StartTools) Connect(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "start.connect", in, o)
}
func (g StartTools) Seer(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "start.seer", in, o)
}

// QuantumTools are the quantum.* tools (quantum algorithms, simulated on our servers).
type QuantumTools struct{ group }

// Quantum returns the quantum.* tools.
func (c *Client) Quantum() QuantumTools { return QuantumTools{group{c}} }

// Quantum returns the quantum.* tools of the package-level client.
func Quantum() QuantumTools { return QuantumTools{group{def()}} }

func (g QuantumTools) Futures(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "quantum.futures", in, o)
}
func (g QuantumTools) Choose(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "quantum.choose", in, o)
}
func (g QuantumTools) Search(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "quantum.search", in, o)
}
func (g QuantumTools) Cycles(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "quantum.cycles", in, o)
}
func (g QuantumTools) Circuit(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "quantum.circuit", in, o)
}
func (g QuantumTools) Links(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "quantum.links", in, o)
}
func (g QuantumTools) SimilarDays(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "quantum.similar_days", in, o)
}
func (g QuantumTools) Mind(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "quantum.mind", in, o)
}
func (g QuantumTools) Learn(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "quantum.learn", in, o)
}
func (g QuantumTools) Entangle(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "quantum.entangle", in, o)
}

// PhysicsTools are the physics.* tools (physics of business).
type PhysicsTools struct{ group }

// Physics returns the physics.* tools.
func (c *Client) Physics() PhysicsTools { return PhysicsTools{group{c}} }

// Physics returns the physics.* tools of the package-level client.
func Physics() PhysicsTools { return PhysicsTools{group{def()}} }

func (g PhysicsTools) Momentum(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "physics.momentum", in, o)
}
func (g PhysicsTools) Waves(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "physics.waves", in, o)
}
func (g PhysicsTools) Cooling(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "physics.cooling", in, o)
}
func (g PhysicsTools) Aftershocks(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "physics.aftershocks", in, o)
}
func (g PhysicsTools) Tipping(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "physics.tipping", in, o)
}
func (g PhysicsTools) Futures(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "physics.futures", in, o)
}
func (g PhysicsTools) Spread(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "physics.spread", in, o)
}
func (g PhysicsTools) Gravity(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "physics.gravity", in, o)
}
func (g PhysicsTools) Flow(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "physics.flow", in, o)
}
func (g PhysicsTools) Equilibrium(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "physics.equilibrium", in, o)
}
func (g PhysicsTools) Entropy(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "physics.entropy", in, o)
}
func (g PhysicsTools) Magnet(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "physics.magnet", in, o)
}

// PatternsTools are the patterns.* tools.
type PatternsTools struct{ group }

// Patterns returns the patterns.* tools.
func (c *Client) Patterns() PatternsTools { return PatternsTools{group{c}} }

// Patterns returns the patterns.* tools of the package-level client.
func Patterns() PatternsTools { return PatternsTools{group{def()}} }

func (g PatternsTools) Find(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "patterns.find", in, o)
}
func (g PatternsTools) Relations(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "patterns.relations", in, o)
}
func (g PatternsTools) Sequences(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "patterns.sequences", in, o)
}
func (g PatternsTools) Baskets(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "patterns.baskets", in, o)
}
func (g PatternsTools) Anomaly(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "patterns.anomaly", in, o)
}
func (g PatternsTools) SkyTest(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "patterns.sky_test", in, o)
}
func (g PatternsTools) MyReport(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "patterns.my_report", in, o)
}

// LearnTools are the learn.* tools.
type LearnTools struct{ group }

// Learn returns the learn.* tools.
func (c *Client) Learn() LearnTools { return LearnTools{group{c}} }

// Learn returns the learn.* tools of the package-level client.
func Learn() LearnTools { return LearnTools{group{def()}} }

func (g LearnTools) Segments(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "learn.segments", in, o)
}
func (g LearnTools) Predict(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "learn.predict", in, o)
}
func (g LearnTools) Drivers(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "learn.drivers", in, o)
}
func (g LearnTools) NextBest(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "learn.next_best", in, o)
}
func (g LearnTools) PaymentsWatch(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "learn.payments_watch", in, o)
}

// CraftTools are the craft.* tools.
type CraftTools struct{ group }

// Craft returns the craft.* tools.
func (c *Client) Craft() CraftTools { return CraftTools{group{c}} }

// Craft returns the craft.* tools of the package-level client.
func Craft() CraftTools { return CraftTools{group{def()}} }

func (g CraftTools) Geomancy(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "craft.geomancy", in, o)
}
func (g CraftTools) Ifa(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "craft.ifa", in, o)
}
func (g CraftTools) Dream(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "craft.dream", in, o)
}
func (g CraftTools) Wheel(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "craft.wheel", in, o)
}
func (g CraftTools) Elements(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "craft.elements", in, o)
}
func (g CraftTools) Spellbook(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "craft.spellbook", in, o)
}
func (g CraftTools) ColoursHerbsStones(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "craft.colours_herbs_stones", in, o)
}
func (g CraftTools) Traditions(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "craft.traditions", in, o)
}
func (g CraftTools) Practice(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "craft.practice", in, o)
}
func (g CraftTools) Compare(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "craft.compare", in, o)
}
func (g CraftTools) Love(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "craft.love", in, o)
}
func (g CraftTools) Space(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "craft.space", in, o)
}

// FaithTools are the faith.* tools.
type FaithTools struct{ group }

// Faith returns the faith.* tools.
func (c *Client) Faith() FaithTools { return FaithTools{group{c}} }

// Faith returns the faith.* tools of the package-level client.
func Faith() FaithTools { return FaithTools{group{def()}} }

func (g FaithTools) Scripture(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "faith.scripture", in, o)
}
func (g FaithTools) Discern(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "faith.discern", in, o)
}
func (g FaithTools) Calendar(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "faith.calendar", in, o)
}
func (g FaithTools) Stewardship(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "faith.stewardship", in, o)
}
func (g FaithTools) PrayerAndReflection(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "faith.prayer_and_reflection", in, o)
}
func (g FaithTools) EthicsCheck(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "faith.ethics_check", in, o)
}

// SkyTools are the sky.* tools.
type SkyTools struct{ group }

// Sky returns the sky.* tools.
func (c *Client) Sky() SkyTools { return SkyTools{group{c}} }

// Sky returns the sky.* tools of the package-level client.
func Sky() SkyTools { return SkyTools{group{def()}} }

func (g SkyTools) BusinessChart(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.business_chart", in, o)
}
func (g SkyTools) Forecast(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.forecast", in, o)
}
func (g SkyTools) Timing(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.timing", in, o)
}
func (g SkyTools) Partners(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.partners", in, o)
}
func (g SkyTools) Vedic(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.vedic", in, o)
}
func (g SkyTools) Chinese(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.chinese", in, o)
}
func (g SkyTools) Tonight(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.tonight", in, o)
}
func (g SkyTools) Events(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.events", in, o)
}
func (g SkyTools) Patterns(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.patterns", in, o)
}
func (g SkyTools) Lots(x ctxT, in any, o ...optT) (*resT, error) { return g.run(x, "sky.lots", in, o) }
func (g SkyTools) Returns(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.returns", in, o)
}
func (g SkyTools) Progressions(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.progressions", in, o)
}
func (g SkyTools) Profections(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.profections", in, o)
}
func (g SkyTools) FixedStars(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.fixed_stars", in, o)
}
func (g SkyTools) Horary(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.horary", in, o)
}
func (g SkyTools) Electional(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.electional", in, o)
}
func (g SkyTools) Relationship(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.relationship", in, o)
}
func (g SkyTools) VedicDeep(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.vedic_deep", in, o)
}
func (g SkyTools) Bazi(x ctxT, in any, o ...optT) (*resT, error) { return g.run(x, "sky.bazi", in, o) }
func (g SkyTools) NineStarKi(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.nine_star_ki", in, o)
}
func (g SkyTools) Relocation(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "sky.relocation", in, o)
}

// AlmanacTools are the almanac.* tools.
type AlmanacTools struct{ group }

// Almanac returns the almanac.* tools.
func (c *Client) Almanac() AlmanacTools { return AlmanacTools{group{c}} }

// Almanac returns the almanac.* tools of the package-level client.
func Almanac() AlmanacTools { return AlmanacTools{group{def()}} }

func (g AlmanacTools) Today(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "almanac.today", in, o)
}
func (g AlmanacTools) PlanetaryHours(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "almanac.planetary_hours", in, o)
}
func (g AlmanacTools) MoonPlan(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "almanac.moon_plan", in, o)
}
func (g AlmanacTools) Ritual(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "almanac.ritual", in, o)
}

// CardsTools are the cards.* tools.
type CardsTools struct{ group }

// Cards returns the cards.* tools.
func (c *Client) Cards() CardsTools { return CardsTools{group{c}} }

// Cards returns the cards.* tools of the package-level client.
func Cards() CardsTools { return CardsTools{group{def()}} }

func (g CardsTools) Tarot(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "cards.tarot", in, o)
}
func (g CardsTools) IChing(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "cards.iching", in, o)
}
func (g CardsTools) Runes(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "cards.runes", in, o)
}
func (g CardsTools) Numerology(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "cards.numerology", in, o)
}
func (g CardsTools) NameCompare(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "cards.name_compare", in, o)
}
func (g CardsTools) Intuition(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "cards.intuition", in, o)
}

// MindTools are the mind.* tools.
type MindTools struct{ group }

// Mind returns the mind.* tools.
func (c *Client) Mind() MindTools { return MindTools{group{c}} }

// Mind returns the mind.* tools of the package-level client.
func Mind() MindTools { return MindTools{group{def()}} }

func (g MindTools) Message(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "mind.message", in, o)
}
func (g MindTools) Customer(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "mind.customer", in, o)
}
func (g MindTools) Pricing(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "mind.pricing", in, o)
}
func (g MindTools) Churn(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "mind.churn", in, o)
}
func (g MindTools) Journey(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "mind.journey", in, o)
}
func (g MindTools) FounderBias(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "mind.founder_bias", in, o)
}
func (g MindTools) Negotiation(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "mind.negotiation", in, o)
}
func (g MindTools) Interests(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "mind.interests", in, o)
}

// SEOTools are the seo.* tools.
type SEOTools struct{ group }

// SEO returns the seo.* tools.
func (c *Client) SEO() SEOTools { return SEOTools{group{c}} }

// SEO returns the seo.* tools of the package-level client.
func SEO() SEOTools { return SEOTools{group{def()}} }

func (g SEOTools) Page(x ctxT, in any, o ...optT) (*resT, error) { return g.run(x, "seo.page", in, o) }
func (g SEOTools) Keywords(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "seo.keywords", in, o)
}
func (g SEOTools) TopicalMap(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "seo.topical_map", in, o)
}
func (g SEOTools) AIAnswers(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "seo.ai_answers", in, o)
}
func (g SEOTools) Brief(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "seo.brief", in, o)
}
func (g SEOTools) Decay(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "seo.decay", in, o)
}
func (g SEOTools) Opportunity(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "seo.opportunity", in, o)
}
func (g SEOTools) Schema(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "seo.schema", in, o)
}

// DecideTools are the decide.* tools.
type DecideTools struct{ group }

// Decide returns the decide.* tools.
func (c *Client) Decide() DecideTools { return DecideTools{group{c}} }

// Decide returns the decide.* tools of the package-level client.
func Decide() DecideTools { return DecideTools{group{def()}} }

func (g DecideTools) Choice(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "decide.choice", in, o)
}
func (g DecideTools) Simulate(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "decide.simulate", in, o)
}
func (g DecideTools) Premortem(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "decide.premortem", in, o)
}
func (g DecideTools) PriceChange(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "decide.price_change", in, o)
}
func (g DecideTools) Runway(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "decide.runway", in, o)
}
func (g DecideTools) Experiment(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "decide.experiment", in, o)
}
func (g DecideTools) Priorities(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "decide.priorities", in, o)
}
func (g DecideTools) Council(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "decide.council", in, o)
}
func (g DecideTools) Forecast(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "decide.forecast", in, o)
}
func (g DecideTools) Commit(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "decide.commit", in, o)
}
func (g DecideTools) Review(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "decide.review", in, o)
}

// MachinesTools are the machines.* tools (hardware, robots and physical operations).
type MachinesTools struct{ group }

// Machines returns the machines.* tools.
func (c *Client) Machines() MachinesTools { return MachinesTools{group{c}} }

// Machines returns the machines.* tools of the package-level client.
func Machines() MachinesTools { return MachinesTools{group{def()}} }

func (g MachinesTools) Fleet(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "machines.fleet", in, o)
}
func (g MachinesTools) Failure(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "machines.failure", in, o)
}
func (g MachinesTools) Maintenance(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "machines.maintenance", in, o)
}
func (g MachinesTools) Sensor(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "machines.sensor", in, o)
}
func (g MachinesTools) OEE(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "machines.oee", in, o)
}
func (g MachinesTools) Yield(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "machines.yield", in, o)
}
func (g MachinesTools) Robotics(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "machines.robotics", in, o)
}
func (g MachinesTools) UnitCost(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "machines.unit_cost", in, o)
}
func (g MachinesTools) Supply(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "machines.supply", in, o)
}
func (g MachinesTools) Warranty(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "machines.warranty", in, o)
}
func (g MachinesTools) Rollout(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "machines.rollout", in, o)
}

// IndustryTools are the industry.* tools.
type IndustryTools struct{ group }

// Industry returns the industry.* tools.
func (c *Client) Industry() IndustryTools { return IndustryTools{group{c}} }

// Industry returns the industry.* tools of the package-level client.
func Industry() IndustryTools { return IndustryTools{group{def()}} }

func (g IndustryTools) Playbook(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "industry.playbook", in, o)
}
func (g IndustryTools) LifeStage(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "industry.life_stage", in, o)
}
func (g IndustryTools) Risks(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "industry.risks", in, o)
}
func (g IndustryTools) Metrics(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "industry.metrics", in, o)
}
func (g IndustryTools) UnitEconomics(x ctxT, in any, o ...optT) (*resT, error) {
	return g.run(x, "industry.unit_economics", in, o)
}
