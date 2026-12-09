@subsys_caching @subsys_cli_ux
@module:src/reporails_cli/interfaces/cli/cache_command.py
Feature: `ails cache clear` removes the maps a check produced
  `ails cache clear` is the command a user runs to rule the stored maps out or to get their
  disk space back. The scenarios drive the REAL `ails` console script on a scratch home: the
  maps come from a real `ails check`, and the models and the settings must survive.

  @e2e @requires_model
  @subsys_runtime
  @module:src/reporails_cli/core/cache/removal.py @module:src/reporails_cli/core/mapper/map_cache.py
  @module:src/reporails_cli/core/mapper/daemon.py
  @subsys_map
  Scenario: Clearing removes the maps, stops the daemon and keeps everything else
    Given a home holding the maps of an "ails check" run
    When I run the cache command "ails cache clear"
    Then the cache command exits 0
    And the cache command output reports the space freed
    And no map file or folder is left in the cache folder
    And the analysis daemon is not running
    And the models and the settings are unchanged

  @e2e
  Scenario: Clearing with no maps stored says there was nothing to clear
    Given a home holding no maps
    When I run the cache command "ails cache clear"
    Then the cache command exits 0
    And the cache command output says "Nothing to clear"

  @e2e @requires_model
  @module:src/reporails_cli/core/cache/removal.py @module:src/reporails_cli/core/mapper/map_cache.py
  @subsys_map
  Scenario: A map folder that cannot be written is named, the rest is cleared and the exit is 1
    Given a home holding the maps of an "ails check" run
    And a map shard folder that cannot be written
    When I run the cache command "ails cache clear"
    Then the cache command exits 1
    And the cache command output names the shard that stayed
    And the cache command output shows no traceback
    And the whole-map folder is gone
