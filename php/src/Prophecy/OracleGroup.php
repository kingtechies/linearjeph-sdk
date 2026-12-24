<?php
declare(strict_types=1);

namespace Linearjeph\Prophecy;

/**
 * The tools of one family, for example $client->decide()->choice(['options' => [...]]). Each method takes
 * (array $input = [], bool $save = false) and returns an OracleResult. Method names are the tool keys in camelCase.
 * A tool added on the server later works through Client::oracle() without any change here.
 */
final class OracleGroup
{
    /** The key table: one entry per tool. */
    public const TOOLS = [
        'start' => ['ask', 'topics', 'explain_report', 'glossary', 'vision', 'brief', 'connect', 'seer'],
        'quantum' => ['futures', 'choose', 'search', 'cycles', 'circuit', 'links', 'similar_days', 'mind', 'learn', 'entangle'],
        'physics' => ['momentum', 'waves', 'cooling', 'aftershocks', 'tipping', 'futures', 'spread', 'gravity', 'flow', 'equilibrium', 'entropy', 'magnet'],
        'patterns' => ['find', 'relations', 'sequences', 'baskets', 'anomaly', 'sky_test', 'my_report'],
        'learn' => ['segments', 'predict', 'drivers', 'next_best', 'payments_watch'],
        'craft' => ['geomancy', 'ifa', 'dream', 'wheel', 'elements', 'spellbook', 'colours_herbs_stones', 'traditions', 'practice', 'compare', 'love', 'space'],
        'faith' => ['scripture', 'discern', 'calendar', 'stewardship', 'prayer_and_reflection', 'ethics_check'],
        'sky' => ['business_chart', 'forecast', 'timing', 'partners', 'vedic', 'chinese', 'tonight', 'events', 'patterns', 'lots', 'returns', 'progressions', 'profections', 'fixed_stars', 'horary', 'electional', 'relationship', 'vedic_deep', 'bazi', 'nine_star_ki', 'relocation'],
        'almanac' => ['today', 'planetary_hours', 'moon_plan', 'ritual'],
        'cards' => ['tarot', 'iching', 'runes', 'numerology', 'name_compare', 'intuition'],
        'mind' => ['message', 'customer', 'pricing', 'churn', 'journey', 'founder_bias', 'negotiation', 'interests'],
        'seo' => ['page', 'keywords', 'topical_map', 'ai_answers', 'brief', 'decay', 'opportunity', 'schema'],
        'decide' => ['choice', 'simulate', 'premortem', 'price_change', 'runway', 'experiment', 'priorities', 'council', 'forecast', 'commit', 'review'],
        'machines' => ['fleet', 'failure', 'maintenance', 'sensor', 'oee', 'yield', 'robotics', 'unit_cost', 'supply', 'warranty', 'rollout'],
        'industry' => ['playbook', 'life_stage', 'risks', 'metrics', 'unit_economics'],
    ];

    public function __construct(private readonly Client $client, private readonly string $prefix)
    {
    }

    /** @param array<int|string,mixed> $args */
    public function __call(string $method, array $args): OracleResult
    {
        $name = strtolower((string) preg_replace('/(?<=[a-z])(?=[A-Z])/', '_', $method));
        if (!in_array($name, self::TOOLS[$this->prefix], true)) {
            throw new \BadMethodCallException("Prophecy: no {$this->prefix} helper named $method; use oracle()");
        }
        return $this->client->oracle("{$this->prefix}.$name", ...$args);
    }
}
